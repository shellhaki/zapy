"""Session record protobuf encoding (mirrors ``src/signal/session/encoding.ts``).

Snapshots convert to/from generated ``WAProto`` messages; records serialize
as ``RecordStructure`` bytes for the session stores. Field labels in errors
match the oracle exactly.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from zapy._proto import WAProto_pb2
from zapy._signal.session import (
    SignalInitialExchangeInfo,
    SignalMessageKey,
    SignalPeer,
    SignalRecvChain,
    SignalSendChain,
    SignalSerializedKeyPair,
    SignalSessionRecord,
    SignalSessionSnapshot,
)
from zapy._util.bytes import assert_byte_length

_MAX_SAFE_INTEGER: int = 2**53 - 1

SignalSessionRow = Mapping[str, Any]
"""Stored session row (mirrors ``SignalSessionRow``)."""

SignalIdentityRow = Mapping[str, Any]
"""Stored identity row (mirrors ``SignalIdentityRow``)."""

_Chain = WAProto_pb2.SessionStructure.Chain
_ChainKey = WAProto_pb2.SessionStructure.Chain.ChainKey
_MessageKey = WAProto_pb2.SessionStructure.Chain.MessageKey
_SessionStructure = WAProto_pb2.SessionStructure


def _as_bytes(value: object, field: str) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise ValueError(f"invalid bytes value for {field}")


def _as_optional_bytes(value: object, field: str = "optional bytes") -> bytes | None:
    if value is None:
        return None
    return _as_bytes(value, field)


def _as_number(value: object, field: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"invalid number value for {field}")
    if isinstance(value, int):
        result = value
    elif isinstance(value, float) and value.is_integer():
        result = int(value)
    else:
        raise ValueError(f"invalid number value for {field}")
    if abs(result) > _MAX_SAFE_INTEGER:
        raise ValueError(f"invalid {field}: {value}")
    return result


def _as_optional_number(value: object, field: str = "optional number") -> int | None:
    if value is None:
        return None
    return _as_number(value, field)


def encode_signal_session_snapshot(session: SignalSessionSnapshot) -> Any:
    """Encode a snapshot as a ``SessionStructure`` message (``sessionVersion`` 3)."""
    snapshot = _SessionStructure()
    snapshot.sessionVersion = 3
    snapshot.localRegistrationId = session.local.reg_id
    snapshot.localIdentityPublic = session.local.pub_key
    snapshot.remoteRegistrationId = session.remote.reg_id
    snapshot.remoteIdentityPublic = session.remote.pub_key
    snapshot.rootKey = session.root_key
    snapshot.previousCounter = session.prev_send_chain_highest_index
    snapshot.senderChain.CopyFrom(_encode_signal_send_chain(session.send_chain))
    snapshot.receiverChains.extend(session.recv_chains)
    info = session.initial_exchange_info
    if info is not None:
        pending = WAProto_pb2.SessionStructure.PendingPreKey()
        if info.remote_one_time_id is not None:
            pending.preKeyId = info.remote_one_time_id
        pending.signedPreKeyId = info.remote_signed_id
        pending.baseKey = info.local_one_time_pub_key
        snapshot.pendingPreKey.CopyFrom(pending)
    if session.alice_base_key is not None:
        snapshot.aliceBaseKey = session.alice_base_key
    return snapshot


def _encode_signal_send_chain(chain: SignalSendChain) -> Any:
    encoded = _Chain()
    encoded.senderRatchetKey = chain.ratchet_key.pub_key
    encoded.senderRatchetKeyPrivate = chain.ratchet_key.priv_key
    encoded.chainKey.CopyFrom(_make_chain_key(chain.next_msg_index, chain.chain_key))
    return encoded


def _make_chain_key(index: int, key: bytes) -> Any:
    chain_key = _ChainKey()
    chain_key.index = index
    chain_key.key = key
    return chain_key


def encode_signal_recv_chain(chain: SignalRecvChain) -> Any:
    """Encode a receive chain head (stashed keys pass through as messages)."""
    encoded = _Chain()
    encoded.senderRatchetKey = chain.ratchet_pub_key
    encoded.chainKey.CopyFrom(_make_chain_key(chain.next_msg_index, chain.chain_key))
    encoded.messageKeys.extend(chain.unused_msg_keys)
    return encoded


def decode_signal_message_key(message_key: Any, field: str) -> SignalMessageKey:
    """Decode and length-check one stashed message key."""
    cipher_key = _as_bytes(
        message_key.cipherKey if message_key.HasField("cipherKey") else None,
        f"{field}.cipherKey",
    )
    assert_byte_length(
        cipher_key, 32, f"invalid {field}.cipherKey length {len(cipher_key)}"
    )
    mac_key = _as_bytes(
        message_key.macKey if message_key.HasField("macKey") else None,
        f"{field}.macKey",
    )
    assert_byte_length(mac_key, 32, f"invalid {field}.macKey length {len(mac_key)}")
    iv = _as_bytes(
        message_key.iv if message_key.HasField("iv") else None, f"{field}.iv"
    )
    assert_byte_length(iv, 16, f"invalid {field}.iv length {len(iv)}")
    return SignalMessageKey(
        index=_as_number(
            message_key.index if message_key.HasField("index") else None,
            f"{field}.index",
        ),
        cipher_key=cipher_key,
        mac_key=mac_key,
        iv=iv,
    )


def decode_signal_recv_chain(chain: Any, field: str) -> SignalRecvChain:
    """Decode a raw receive chain (message keys stay raw until selected)."""
    if not chain.HasField("chainKey"):
        raise ValueError(f"missing {field}.chainKey")
    chain_key = chain.chainKey
    ratchet_pub_key = _as_bytes(
        chain.senderRatchetKey if chain.HasField("senderRatchetKey") else None,
        f"{field}.senderRatchetKey",
    )
    assert_byte_length(
        ratchet_pub_key,
        33,
        f"invalid {field}.senderRatchetKey length {len(ratchet_pub_key)}",
    )
    chain_key_bytes = _as_bytes(
        chain_key.key if chain_key.HasField("key") else None, f"{field}.chainKey.key"
    )
    assert_byte_length(
        chain_key_bytes,
        32,
        f"invalid {field}.chainKey.key length {len(chain_key_bytes)}",
    )
    return SignalRecvChain(
        ratchet_pub_key=ratchet_pub_key,
        next_msg_index=_as_number(
            chain_key.index if chain_key.HasField("index") else None,
            f"{field}.chainKey.index",
        ),
        chain_key=chain_key_bytes,
        unused_msg_keys=tuple(chain.messageKeys),
    )


def _decode_signal_send_chain(chain: Any, field: str) -> SignalSendChain:
    if not chain.HasField("chainKey"):
        raise ValueError(f"missing {field}.chainKey")
    chain_key = chain.chainKey
    private_key = _as_optional_bytes(
        chain.senderRatchetKeyPrivate
        if chain.HasField("senderRatchetKeyPrivate")
        else None,
        f"{field}.senderRatchetKeyPrivate",
    )
    if private_key is None:
        raise ValueError(f"missing {field}.senderRatchetKeyPrivate")
    assert_byte_length(
        private_key,
        32,
        f"invalid {field}.senderRatchetKeyPrivate length {len(private_key)}",
    )
    ratchet_pub_key = _as_bytes(
        chain.senderRatchetKey if chain.HasField("senderRatchetKey") else None,
        f"{field}.senderRatchetKey",
    )
    assert_byte_length(
        ratchet_pub_key,
        33,
        f"invalid {field}.senderRatchetKey length {len(ratchet_pub_key)}",
    )
    chain_key_bytes = _as_bytes(
        chain_key.key if chain_key.HasField("key") else None, f"{field}.chainKey.key"
    )
    assert_byte_length(
        chain_key_bytes,
        32,
        f"invalid {field}.chainKey.key length {len(chain_key_bytes)}",
    )
    return SignalSendChain(
        ratchet_key=SignalSerializedKeyPair(
            pub_key=ratchet_pub_key, priv_key=private_key
        ),
        next_msg_index=_as_number(
            chain_key.index if chain_key.HasField("index") else None,
            f"{field}.chainKey.index",
        ),
        chain_key=chain_key_bytes,
    )


def decode_signal_session_snapshot(session: Any, field: str) -> SignalSessionSnapshot:
    """Decode a raw session snapshot, length-checking every key field."""
    if not session.HasField("senderChain"):
        raise ValueError(f"missing {field}.senderChain")
    pending_pre_key = (
        session.pendingPreKey if session.HasField("pendingPreKey") else None
    )
    local_pub_key = _as_bytes(
        session.localIdentityPublic
        if session.HasField("localIdentityPublic")
        else None,
        f"{field}.localIdentityPublic",
    )
    assert_byte_length(
        local_pub_key,
        33,
        f"invalid {field}.localIdentityPublic length {len(local_pub_key)}",
    )
    remote_pub_key = _as_bytes(
        session.remoteIdentityPublic
        if session.HasField("remoteIdentityPublic")
        else None,
        f"{field}.remoteIdentityPublic",
    )
    assert_byte_length(
        remote_pub_key,
        33,
        f"invalid {field}.remoteIdentityPublic length {len(remote_pub_key)}",
    )
    root_key = _as_bytes(
        session.rootKey if session.HasField("rootKey") else None, f"{field}.rootKey"
    )
    assert_byte_length(root_key, 32, f"invalid {field}.rootKey length {len(root_key)}")
    local_one_time_pub_key = (
        _as_bytes(
            pending_pre_key.baseKey if pending_pre_key.HasField("baseKey") else None,
            f"{field}.pendingPreKey.baseKey",
        )
        if pending_pre_key is not None
        else None
    )
    if local_one_time_pub_key is not None:
        assert_byte_length(
            local_one_time_pub_key,
            33,
            f"invalid {field}.pendingPreKey.baseKey"
            f" length {len(local_one_time_pub_key)}",
        )
    alice_base_key = _as_optional_bytes(
        session.aliceBaseKey if session.HasField("aliceBaseKey") else None,
        f"{field}.aliceBaseKey",
    )
    if alice_base_key is not None:
        assert_byte_length(
            alice_base_key,
            33,
            f"invalid {field}.aliceBaseKey length {len(alice_base_key)}",
        )
    initial_exchange_info: SignalInitialExchangeInfo | None = None
    if pending_pre_key is not None:
        if not pending_pre_key.HasField("signedPreKeyId"):
            raise ValueError(f"missing {field}.pendingPreKey.signedPreKeyId")
        initial_exchange_info = SignalInitialExchangeInfo(
            remote_one_time_id=_as_optional_number(
                pending_pre_key.preKeyId
                if pending_pre_key.HasField("preKeyId")
                else None,
                f"{field}.pendingPreKey.preKeyId",
            ),
            remote_signed_id=_as_number(
                pending_pre_key.signedPreKeyId, f"{field}.pendingPreKey.signedPreKeyId"
            ),
            local_one_time_pub_key=local_one_time_pub_key
            if local_one_time_pub_key is not None
            else _as_bytes(None, f"{field}.pendingPreKey.baseKey"),
        )
    return SignalSessionSnapshot(
        local=SignalPeer(
            reg_id=_as_number(
                session.localRegistrationId
                if session.HasField("localRegistrationId")
                else None,
                f"{field}.localRegistrationId",
            ),
            pub_key=local_pub_key,
        ),
        remote=SignalPeer(
            reg_id=_as_number(
                session.remoteRegistrationId
                if session.HasField("remoteRegistrationId")
                else None,
                f"{field}.remoteRegistrationId",
            ),
            pub_key=remote_pub_key,
        ),
        root_key=root_key,
        send_chain=_decode_signal_send_chain(
            session.senderChain, f"{field}.senderChain"
        ),
        recv_chains=tuple(session.receiverChains),
        initial_exchange_info=initial_exchange_info,
        prev_send_chain_highest_index=_as_optional_number(
            session.previousCounter if session.HasField("previousCounter") else None,
            f"{field}.previousCounter",
        )
        or 0,
        alice_base_key=alice_base_key,
    )


def encode_signal_session_record(record: SignalSessionRecord) -> bytes:
    """Serialize a session record (current plus previous sessions) to bytes."""
    encoded: Any = WAProto_pb2.RecordStructure()
    encoded.currentSession.CopyFrom(encode_signal_session_snapshot(record))
    encoded.previousSessions.extend(record.prev_sessions)
    blob: bytes = encoded.SerializeToString()
    return blob


def decode_signal_session_record(raw: object) -> SignalSessionRecord:
    """Decode stored ``RecordStructure`` bytes; throws when current is missing."""
    decoded = WAProto_pb2.RecordStructure.FromString(
        _as_bytes(raw, "signal_sessions.record")
    )
    if not decoded.HasField("currentSession"):
        raise ValueError("missing signal_sessions.record.currentSession")
    current = decode_signal_session_snapshot(
        decoded.currentSession, "signal_sessions.currentSession"
    )
    return SignalSessionRecord(
        local=current.local,
        remote=current.remote,
        root_key=current.root_key,
        send_chain=current.send_chain,
        recv_chains=current.recv_chains,
        initial_exchange_info=current.initial_exchange_info,
        prev_send_chain_highest_index=current.prev_send_chain_highest_index,
        alice_base_key=current.alice_base_key,
        prev_sessions=tuple(decoded.previousSessions),
    )


def decode_signal_remote_identity(raw: object) -> bytes:
    """Read a stored remote identity blob into bytes (validates byte-shape)."""
    return _as_bytes(raw, "signal_identity.identity_key")


__all__ = [
    "decode_signal_message_key",
    "decode_signal_recv_chain",
    "decode_signal_remote_identity",
    "decode_signal_session_record",
    "decode_signal_session_snapshot",
    "encode_signal_recv_chain",
    "encode_signal_session_record",
    "encode_signal_session_snapshot",
]
