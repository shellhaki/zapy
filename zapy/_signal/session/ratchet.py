"""Double-ratchet encrypt/decrypt (mirrors ``src/signal/session/SignalRatchet.ts``).

Pure key derivation plus AES-CBC payload crypto; synchronous throughout
(the oracle is only async for its crypto thread pool). Errors match the
oracle strings exactly.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace

from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.keys import prepend_version, to_serialized_pub_key
from zapy._crypto.core.primitives import (
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    hmac_sha256_sign,
)
from zapy._proto import WAProto_pb2
from zapy._signal.session import (
    CHAIN_KEY_LABEL,
    FUTURE_MESSAGES_MAX,
    MAX_TRACKED_RECV_CHAINS,
    MAX_UNUSED_KEYS,
    MESSAGE_KEY_LABEL,
    SIGNAL_MAC_SIZE,
    SIGNAL_VERSION,
    WHISPER_MESSAGE_KEYS_INFO,
    ParsedPreKeySignalMessage,
    ParsedSignalMessage,
    SignalMessageKey,
    SignalRecvChain,
    SignalSessionRecord,
)
from zapy._signal.session.encoding import (
    decode_signal_message_key,
    decode_signal_recv_chain,
    decode_signal_session_snapshot,
    encode_signal_recv_chain,
    encode_signal_session_snapshot,
)
from zapy._signal.session.session import (
    calculate_ratchet,
    generate_serialized_key_pair,
    snapshot_to_record,
)
from zapy._util.bytes import uint8_equal, uint8_timing_safe_equal


@dataclass(frozen=True, slots=True)
class DerivedMsgKey:
    """Next chain key plus the message key derived at one index."""

    next_chain_key: bytes
    message_key: SignalMessageKey


@dataclass(frozen=True, slots=True)
class SelectedMessageKey:
    """The key for a counter plus the chain advanced past it."""

    message_key: SignalMessageKey
    updated_chain: SignalRecvChain


@dataclass(frozen=True, slots=True)
class EncryptedMessage:
    """Ratchet ciphertext plus its envelope kind (``msg`` or ``pkmsg``)."""

    type: str
    ciphertext: bytes


@dataclass(frozen=True, slots=True)
class NewSessionInfo:
    """Session-rotation facts produced when a decrypt creates a session."""

    new_identity: bytes | None
    base_session: SignalSessionRecord
    used_pre_key: int | None


@dataclass(frozen=True, slots=True)
class DecryptOutcome:
    """Updated session, plaintext, and optional rotation facts."""

    updated_session: SignalSessionRecord
    plaintext: bytes
    new_session_info: NewSessionInfo | None


def _split_msg_key(index: int, key_bytes: bytes) -> SignalMessageKey:
    if len(key_bytes) < 80:
        raise ValueError("invalid message key length")
    return SignalMessageKey(
        index=index,
        cipher_key=key_bytes[0:32],
        mac_key=key_bytes[32:64],
        iv=key_bytes[64:80],
    )


def _derive_msg_key_from_chain_key(
    index: int, chain_key: bytes | bytearray
) -> DerivedMsgKey:
    next_chain_raw = hmac_sha256_sign(bytes(chain_key), CHAIN_KEY_LABEL)
    message_input_key = hmac_sha256_sign(bytes(chain_key), MESSAGE_KEY_LABEL)
    expanded = hkdf(message_input_key, None, WHISPER_MESSAGE_KEYS_INFO, 80)
    return DerivedMsgKey(
        next_chain_key=next_chain_raw[0:32],
        message_key=_split_msg_key(index, expanded),
    )


def derive_msg_key(index: int, chain_key: bytes | bytearray) -> DerivedMsgKey:
    """Derive the message key at ``index`` and the next chain key."""
    return _derive_msg_key_from_chain_key(index, chain_key)


def select_message_key(
    chain: SignalRecvChain, target_counter: int
) -> SelectedMessageKey:
    """Advance ``chain`` to ``target_counter``, stashing skipped keys."""
    delta = target_counter - chain.next_msg_index
    if delta > FUTURE_MESSAGES_MAX:
        raise ValueError("message too far in future")
    unused = chain.unused_msg_keys
    if delta < 0:
        found = next(
            (
                position
                for position, entry in enumerate(unused)
                if entry.HasField("index") and entry.index == target_counter
            ),
            None,
        )
        if found is None:
            raise ValueError("duplicate message")
        message_key = decode_signal_message_key(
            unused[found], f"unusedMsgKeys[{found}]"
        )
        remaining = tuple(entry for i, entry in enumerate(unused) if i != found)
        return SelectedMessageKey(
            message_key=message_key,
            updated_chain=SignalRecvChain(
                ratchet_pub_key=chain.ratchet_pub_key,
                next_msg_index=chain.next_msg_index,
                chain_key=chain.chain_key,
                unused_msg_keys=remaining,
            ),
        )
    chain_key = chain.chain_key
    first = _derive_msg_key_from_chain_key(chain.next_msg_index, chain_key)
    current_message_key = first.message_key
    chain_key = first.next_chain_key
    if delta == 0:
        return SelectedMessageKey(
            message_key=current_message_key,
            updated_chain=SignalRecvChain(
                ratchet_pub_key=chain.ratchet_pub_key,
                next_msg_index=target_counter + 1,
                chain_key=chain_key,
                unused_msg_keys=unused,
            ),
        )
    next_unused = list(unused)
    overflow = delta + len(unused) - MAX_UNUSED_KEYS
    if overflow > 0:
        del next_unused[0:overflow]
        overflow -= len(unused)
    for counter in range(chain.next_msg_index + 1, target_counter + 1):
        if overflow > 0:
            overflow -= 1
        else:
            stashed = WAProto_pb2.SessionStructure.Chain.MessageKey()
            stashed.index = current_message_key.index
            stashed.cipherKey = current_message_key.cipher_key
            stashed.macKey = current_message_key.mac_key
            stashed.iv = current_message_key.iv
            next_unused.append(stashed)
        derived = _derive_msg_key_from_chain_key(counter, chain_key)
        current_message_key = derived.message_key
        chain_key = derived.next_chain_key
    return SelectedMessageKey(
        message_key=current_message_key,
        updated_chain=SignalRecvChain(
            ratchet_pub_key=chain.ratchet_pub_key,
            next_msg_index=target_counter + 1,
            chain_key=chain_key,
            unused_msg_keys=tuple(next_unused),
        ),
    )


def encrypt_msg(
    session: SignalSessionRecord, plaintext: bytes | bytearray
) -> tuple[SignalSessionRecord, EncryptedMessage]:
    """Encrypt one message, advancing the send chain (``pkmsg`` when fresh)."""
    derived = derive_msg_key(
        session.send_chain.next_msg_index, session.send_chain.chain_key
    )
    message_key = derived.message_key
    ciphertext = aes_cbc_encrypt(
        message_key.cipher_key, message_key.iv, bytes(plaintext)
    )
    signal_payload = WAProto_pb2.SignalMessage()
    signal_payload.ratchetKey = session.send_chain.ratchet_key.pub_key
    signal_payload.counter = message_key.index
    signal_payload.previousCounter = session.prev_send_chain_highest_index
    signal_payload.ciphertext = ciphertext
    versioned = prepend_version(signal_payload.SerializeToString(), SIGNAL_VERSION)
    mac = hmac_sha256_sign(
        message_key.mac_key,
        [session.local.pub_key, session.remote.pub_key, versioned],
    )
    signal_message = versioned + mac[0:SIGNAL_MAC_SIZE]
    kind = "msg"
    output = signal_message
    if session.initial_exchange_info is not None:
        pre_key_payload = WAProto_pb2.PreKeySignalMessage()
        pre_key_payload.registrationId = session.local.reg_id
        if session.initial_exchange_info.remote_one_time_id is not None:
            pre_key_payload.preKeyId = session.initial_exchange_info.remote_one_time_id
        pre_key_payload.signedPreKeyId = session.initial_exchange_info.remote_signed_id
        pre_key_payload.baseKey = session.initial_exchange_info.local_one_time_pub_key
        pre_key_payload.identityKey = session.local.pub_key
        pre_key_payload.message = signal_message
        kind = "pkmsg"
        output = prepend_version(pre_key_payload.SerializeToString(), SIGNAL_VERSION)
    updated = replace(
        session,
        send_chain=replace(
            session.send_chain,
            next_msg_index=message_key.index + 1,
            chain_key=derived.next_chain_key,
        ),
    )
    return updated, EncryptedMessage(type=kind, ciphertext=output)


def decrypt_msg(
    session: SignalSessionRecord | None,
    parsed: ParsedSignalMessage,
    on_prev_session_decrypt_error: Callable[[Exception, int], None] | None = None,
) -> DecryptOutcome:
    """Decrypt with the current session, falling back to previous sessions."""
    if session is None:
        raise ValueError("signal session not found")
    try:
        updated_session, plaintext = decrypt_msg_from_session(session, parsed)
        return DecryptOutcome(
            updated_session=updated_session,
            plaintext=plaintext,
            new_session_info=None,
        )
    except Exception:
        for index, raw_prev in enumerate(session.prev_sessions):
            try:
                decoded_prev = decode_signal_session_snapshot(
                    raw_prev, f"prevSessions[{index}]"
                )
                prev_session = snapshot_to_record(decoded_prev)
                updated_prev, plaintext = decrypt_msg_from_session(prev_session, parsed)
                merged_prev_sessions: tuple[WAProto_pb2.SessionStructure, ...] = (
                    encode_signal_session_snapshot(session),
                    *(
                        prev
                        for i, prev in enumerate(session.prev_sessions)
                        if i != index
                    ),
                )
                updated_session = replace(
                    updated_prev, prev_sessions=merged_prev_sessions
                )
                return DecryptOutcome(
                    updated_session=updated_session,
                    plaintext=plaintext,
                    new_session_info=NewSessionInfo(
                        new_identity=None
                        if uint8_equal(
                            updated_session.remote.pub_key, session.remote.pub_key
                        )
                        else updated_session.remote.pub_key,
                        base_session=prev_session,
                        used_pre_key=None,
                    ),
                )
            except Exception as prev_error:
                if on_prev_session_decrypt_error is not None:
                    on_prev_session_decrypt_error(prev_error, index)
                continue
        raise


def decrypt_msg_from_session(
    session: SignalSessionRecord,
    message: ParsedSignalMessage | ParsedPreKeySignalMessage,
) -> tuple[SignalSessionRecord, bytes]:
    """Decrypt one envelope against a single session, ratcheting as needed."""
    ratchet_pub_key = to_serialized_pub_key(message.ratchet_pub_key)
    recv_chain_index = next(
        (
            index
            for index, key in enumerate(session.recv_chains)
            if key.senderRatchetKey
            and uint8_equal(bytes(key.senderRatchetKey), ratchet_pub_key)
        ),
        -1,
    )
    if recv_chain_index == -1:
        recv_ratchet = calculate_ratchet(
            session.root_key, session.send_chain.ratchet_key, ratchet_pub_key
        )
        selected = select_message_key(
            SignalRecvChain(
                ratchet_pub_key=ratchet_pub_key,
                next_msg_index=0,
                chain_key=recv_ratchet.chain_key,
                unused_msg_keys=(),
            ),
            message.counter,
        )
        new_send_ratchet = generate_serialized_key_pair()
        send_ratchet = calculate_ratchet(
            recv_ratchet.root_key, new_send_ratchet, ratchet_pub_key
        )
        next_recv_chains = list(session.recv_chains[-MAX_TRACKED_RECV_CHAINS:])
        next_recv_chains.append(encode_signal_recv_chain(selected.updated_chain))
        updated_session = replace(
            session,
            root_key=send_ratchet.root_key,
            recv_chains=tuple(next_recv_chains),
            send_chain=replace(
                session.send_chain,
                ratchet_key=new_send_ratchet,
                next_msg_index=0,
                chain_key=send_ratchet.chain_key,
            ),
            initial_exchange_info=None,
            prev_send_chain_highest_index=max(session.send_chain.next_msg_index - 1, 0),
        )
    else:
        decoded = decode_signal_recv_chain(
            session.recv_chains[recv_chain_index], f"recvChains[{recv_chain_index}]"
        )
        selected = select_message_key(decoded, message.counter)
        next_recv_chains = list(session.recv_chains)
        next_recv_chains[recv_chain_index] = encode_signal_recv_chain(
            selected.updated_chain
        )
        updated_session = replace(session, recv_chains=tuple(next_recv_chains))
    selected_message_key = selected.message_key
    payload_without_mac = message.version_content_mac[:-SIGNAL_MAC_SIZE]
    expected_mac = hmac_sha256_sign(
        selected_message_key.mac_key,
        [session.remote.pub_key, session.local.pub_key, payload_without_mac],
    )
    received_mac = message.version_content_mac[-SIGNAL_MAC_SIZE:]
    if not uint8_timing_safe_equal(expected_mac[0:SIGNAL_MAC_SIZE], received_mac):
        raise ValueError("invalid message mac")
    plaintext = aes_cbc_decrypt(
        selected_message_key.cipher_key,
        selected_message_key.iv,
        message.ciphertext,
    )
    return updated_session, plaintext


__all__ = [
    "DecryptOutcome",
    "DerivedMsgKey",
    "EncryptedMessage",
    "NewSessionInfo",
    "SelectedMessageKey",
    "decrypt_msg",
    "decrypt_msg_from_session",
    "derive_msg_key",
    "encrypt_msg",
    "select_message_key",
]
