"""X3DH session initiation (mirrors ``src/signal/session/SignalSession.ts``).

All key agreement is synchronous (``cryptography`` is fast; the oracle only
goes async for its thread pool). Only the registration lookup touches a
store and stays async.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from zapy._crypto.core.hkdf import hkdf_split
from zapy._crypto.core.keys import to_raw_pub_key, to_serialized_pub_key
from zapy._crypto.curves.types import SignalKeyPair
from zapy._crypto.curves.x25519 import X25519
from zapy._proto import WAProto_pb2
from zapy._signal.session import (
    SIGNAL_PREFIX,
    WHISPER_RATCHET_INFO,
    WHISPER_TEXT_INFO,
    SignalInitialExchangeInfo,
    SignalPeer,
    SignalPreKeyBundle,
    SignalSerializedKeyPair,
    SignalSendChain,
    SignalSessionRecord,
    SignalSessionSnapshot,
)
from zapy._signal.session.encoding import (
    decode_signal_session_snapshot,
    encode_signal_session_snapshot,
)
from zapy._store.contracts.signal import WaSignalStore
from zapy._util.bytes import concat_bytes, uint8_equal


@dataclass(frozen=True, slots=True)
class LocalIdentityContext:
    """Local registration identity used to initiate outgoing sessions."""

    reg_id: int
    static_key_pair: SignalSerializedKeyPair


@dataclass(frozen=True, slots=True)
class IncomingRatchetKeys:
    """Local key material referenced by an incoming pre-key message."""

    signed: SignalSerializedKeyPair
    ratchet: SignalSerializedKeyPair
    one_time: SignalSerializedKeyPair | None = None


@dataclass(frozen=True, slots=True)
class RatchetResult:
    """Root/chain keys derived from one Diffie-Hellman ratchet step."""

    root_key: bytes
    chain_key: bytes


def snapshot_to_record(snapshot: SignalSessionSnapshot) -> SignalSessionRecord:
    """Wrap a snapshot as a record with no previous sessions."""
    return SignalSessionRecord(
        local=snapshot.local,
        remote=snapshot.remote,
        root_key=snapshot.root_key,
        send_chain=snapshot.send_chain,
        recv_chains=snapshot.recv_chains,
        initial_exchange_info=snapshot.initial_exchange_info,
        prev_send_chain_highest_index=snapshot.prev_send_chain_highest_index,
        alice_base_key=snapshot.alice_base_key,
        prev_sessions=(),
    )


def find_matching_session(
    session: SignalSessionRecord | None, session_base_key: bytes | bytearray
) -> SignalSessionRecord | None:
    """Return the session (current or previous) matching ``session_base_key``."""
    if session is None:
        return None
    serialized_base_key = to_serialized_pub_key(session_base_key)
    if session.alice_base_key is not None and uint8_equal(
        session.alice_base_key, serialized_base_key
    ):
        return session
    for index, raw_prev in enumerate(session.prev_sessions):
        if not raw_prev.aliceBaseKey or not uint8_equal(
            bytes(raw_prev.aliceBaseKey), serialized_base_key
        ):
            continue
        decoded = decode_signal_session_snapshot(raw_prev, f"prevSessions[{index}]")
        prev_sessions: tuple[Any, ...] = (
            encode_signal_session_snapshot(session),
            *(prev for i, prev in enumerate(session.prev_sessions) if i != index),
        )
        return SignalSessionRecord(
            local=decoded.local,
            remote=decoded.remote,
            root_key=decoded.root_key,
            send_chain=decoded.send_chain,
            recv_chains=decoded.recv_chains,
            initial_exchange_info=decoded.initial_exchange_info,
            prev_send_chain_highest_index=decoded.prev_send_chain_highest_index,
            alice_base_key=decoded.alice_base_key,
            prev_sessions=prev_sessions,
        )
    return None


async def require_local_identity(store: WaSignalStore) -> LocalIdentityContext:
    """Load the local registration identity; throws when nothing is stored."""
    registration = await store.get_registration_info()
    if registration is None:
        raise ValueError("registration info not found")
    return LocalIdentityContext(
        reg_id=registration.registration_id,
        static_key_pair=to_serialized_key_pair(registration.identity_key_pair),
    )


def initiate_session_outgoing(
    local: LocalIdentityContext,
    remote_bundle: SignalPreKeyBundle,
    local_one_time_base: SignalSerializedKeyPair,
) -> SignalSessionRecord:
    """Build an outgoing session from a remote pre-key bundle (Alice side)."""
    remote_identity = to_serialized_pub_key(remote_bundle.identity)
    remote_signed_key = to_serialized_pub_key(remote_bundle.signed_key.public_key)
    remote_one_time_key = (
        to_serialized_pub_key(remote_bundle.one_time_key.public_key)
        if remote_bundle.one_time_key is not None
        else None
    )
    remote_ratchet_key = to_serialized_pub_key(
        remote_bundle.ratchet_key
        if remote_bundle.ratchet_key is not None
        else remote_bundle.signed_key.public_key
    )
    signed_dh = ecdh(local.static_key_pair.priv_key, remote_signed_key)
    identity_dh = ecdh(local_one_time_base.priv_key, remote_identity)
    base_dh = ecdh(local_one_time_base.priv_key, remote_signed_key)
    one_time_dh = (
        ecdh(local_one_time_base.priv_key, remote_one_time_key)
        if remote_one_time_key is not None
        else None
    )
    secret = concat_bytes(
        [
            SIGNAL_PREFIX,
            signed_dh,
            identity_dh,
            base_dh,
            *([one_time_dh] if one_time_dh is not None else []),
        ]
    )
    root_key, chain_key = hkdf_split(secret, None, WHISPER_TEXT_INFO)
    recv_chain = WAProto_pb2.SessionStructure.Chain()
    recv_chain.senderRatchetKey = remote_ratchet_key
    recv_chain.chainKey.index = 0
    recv_chain.chainKey.key = chain_key
    send_ratchet = generate_serialized_key_pair()
    send_result = calculate_ratchet(root_key, send_ratchet, remote_ratchet_key)
    return SignalSessionRecord(
        local=SignalPeer(reg_id=local.reg_id, pub_key=local.static_key_pair.pub_key),
        remote=SignalPeer(reg_id=remote_bundle.reg_id, pub_key=remote_identity),
        root_key=send_result.root_key,
        recv_chains=(recv_chain,),
        send_chain=SignalSendChain(
            ratchet_key=send_ratchet, next_msg_index=0, chain_key=send_result.chain_key
        ),
        initial_exchange_info=SignalInitialExchangeInfo(
            remote_one_time_id=remote_bundle.one_time_key.id
            if remote_bundle.one_time_key is not None
            else None,
            remote_signed_id=remote_bundle.signed_key.id,
            local_one_time_pub_key=local_one_time_base.pub_key,
        ),
        prev_send_chain_highest_index=0,
        prev_sessions=(),
        alice_base_key=local_one_time_base.pub_key,
    )


def initiate_session_incoming(
    local: LocalIdentityContext,
    remote: SignalPeer,
    session_base_key: bytes | bytearray,
    local_keys: IncomingRatchetKeys,
) -> SignalSessionRecord:
    """Build an incoming session from a pre-key message (Bob side)."""
    base_key = to_serialized_pub_key(session_base_key)
    remote_pub = to_serialized_pub_key(remote.pub_key)
    identity_dh = ecdh(local_keys.signed.priv_key, remote_pub)
    static_dh = ecdh(local.static_key_pair.priv_key, base_key)
    signed_dh = ecdh(local_keys.signed.priv_key, base_key)
    one_time_dh = (
        ecdh(local_keys.one_time.priv_key, base_key)
        if local_keys.one_time is not None
        else None
    )
    secret = concat_bytes(
        [
            SIGNAL_PREFIX,
            identity_dh,
            static_dh,
            signed_dh,
            *([one_time_dh] if one_time_dh is not None else []),
        ]
    )
    root_key, chain_key = hkdf_split(secret, None, WHISPER_TEXT_INFO)
    return SignalSessionRecord(
        local=SignalPeer(reg_id=local.reg_id, pub_key=local.static_key_pair.pub_key),
        remote=SignalPeer(reg_id=remote.reg_id, pub_key=remote_pub),
        root_key=root_key,
        recv_chains=(),
        send_chain=SignalSendChain(
            ratchet_key=local_keys.ratchet, next_msg_index=0, chain_key=chain_key
        ),
        initial_exchange_info=None,
        prev_send_chain_highest_index=0,
        prev_sessions=(),
        alice_base_key=base_key,
    )


def calculate_ratchet(
    root_key: bytes | bytearray,
    local_ratchet: SignalSerializedKeyPair,
    remote_ratchet_pub_key: bytes | bytearray,
) -> RatchetResult:
    """Advance the root key with one DH ratchet step."""
    shared_secret = ecdh(local_ratchet.priv_key, remote_ratchet_pub_key)
    next_root_key, chain_key = hkdf_split(
        shared_secret, bytes(root_key), WHISPER_RATCHET_INFO
    )
    return RatchetResult(root_key=next_root_key, chain_key=chain_key)


def generate_serialized_key_pair() -> SignalSerializedKeyPair:
    """Generate a fresh X25519 pair with a serialized public key."""
    return to_serialized_key_pair(X25519.generate_key_pair())


def to_serialized_key_pair(pair: SignalKeyPair) -> SignalSerializedKeyPair:
    """Split a raw key pair into serialized-public plus raw-private form."""
    return SignalSerializedKeyPair(
        pub_key=to_serialized_pub_key(pair.pub_key), priv_key=bytes(pair.priv_key)
    )


def ecdh(private_key: bytes | bytearray, public_key: bytes | bytearray) -> bytes:
    """X25519 shared secret against a (possibly serialized) public key."""
    return X25519.scalar_mult(bytes(private_key), to_raw_pub_key(bytes(public_key)))


__all__ = [
    "IncomingRatchetKeys",
    "LocalIdentityContext",
    "RatchetResult",
    "calculate_ratchet",
    "ecdh",
    "find_matching_session",
    "generate_serialized_key_pair",
    "initiate_session_incoming",
    "initiate_session_outgoing",
    "require_local_identity",
    "snapshot_to_record",
    "to_serialized_key_pair",
]
