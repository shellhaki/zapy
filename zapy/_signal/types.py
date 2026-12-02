"""Signal record shapes (mirrors ``src/signal/types.ts``).

Raw protobuf chains/snapshots are kept as the generated ``WAProto`` message
objects (mirrors ``RawSignalRecvChain`` / ``RawSignalSessionSnapshot``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from zapy._crypto.curves.types import SignalKeyPair
from zapy._proto import WAProto_pb2


@dataclass(frozen=True, slots=True)
class RegistrationInfo:
    """Identity key pair plus registration id used by the handshake payload."""

    registration_id: int
    identity_key_pair: SignalKeyPair


@dataclass(frozen=True, slots=True)
class SignedPreKeyRecord:
    """Signed pre-key used by the registration payload."""

    key_id: int
    key_pair: SignalKeyPair
    signature: bytes
    uploaded: bool = False


@dataclass(frozen=True, slots=True)
class PreKeyRecord:
    """One-time pre-key record."""

    key_id: int
    key_pair: SignalKeyPair
    uploaded: bool = False


@dataclass(frozen=True, slots=True)
class SignalAddress:
    """A Signal peer address: user, optional server, device id."""

    user: str
    device: int
    server: str | None = None


@dataclass(frozen=True, slots=True)
class SignalPeer:
    """Registration id plus identity public key of a session peer."""

    reg_id: int
    pub_key: bytes


@dataclass(frozen=True, slots=True)
class SignalSerializedKeyPair:
    """A key pair in transit form (same shape as :class:`SignalKeyPair`)."""

    pub_key: bytes
    priv_key: bytes


@dataclass(frozen=True, slots=True)
class SignalMessageKey:
    """A single cached message key of a receive chain."""

    index: int
    cipher_key: bytes
    mac_key: bytes
    iv: bytes


# Raw protobuf recv chain kept as-is to avoid eager decode (mirrors
# ``RawSignalRecvChain``).
RawSignalRecvChain = WAProto_pb2.SessionStructure.Chain


@dataclass(frozen=True, slots=True)
class SignalRecvChain:
    """A decoded receive chain with its not-yet-used message keys."""

    ratchet_pub_key: bytes
    next_msg_index: int
    chain_key: bytes
    unused_msg_keys: tuple[Any, ...] = ()


@dataclass(frozen=True, slots=True)
class SignalSendChain:
    """The active send chain: ratchet key, message index, chain key."""

    ratchet_key: SignalSerializedKeyPair
    next_msg_index: int
    chain_key: bytes


@dataclass(frozen=True, slots=True)
class SignalInitialExchangeInfo:
    """Bookkeeping for the X3DH exchange that opened the session."""

    remote_one_time_id: int | None
    remote_signed_id: int
    local_one_time_pub_key: bytes


@dataclass(frozen=True, slots=True)
class SignalSessionSnapshot:
    """Decoded view of the current session (mirrors ``SignalSessionRecord`` base)."""

    local: SignalPeer
    remote: SignalPeer
    root_key: bytes
    send_chain: SignalSendChain
    recv_chains: tuple[Any, ...]
    initial_exchange_info: SignalInitialExchangeInfo | None
    prev_send_chain_highest_index: int
    alice_base_key: bytes | None


# Raw protobuf session snapshot kept as-is (mirrors
# ``RawSignalSessionSnapshot``).
RawSignalSessionSnapshot = WAProto_pb2.SessionStructure


@dataclass(frozen=True, slots=True)
class SignalSessionRecord(SignalSessionSnapshot):
    """A session snapshot plus archived previous sessions."""

    prev_sessions: tuple[Any, ...] = ()


@dataclass(frozen=True, slots=True)
class SignalPreKeyBundleSignedKey:
    """The signed part of a fetched pre-key bundle."""

    id: int
    public_key: bytes
    signature: bytes


@dataclass(frozen=True, slots=True)
class SignalPreKeyBundleOneTimeKey:
    """The optional one-time part of a fetched pre-key bundle."""

    id: int
    public_key: bytes


@dataclass(frozen=True, slots=True)
class SignalPreKeyBundle:
    """A contact's pre-key bundle used to open a session."""

    reg_id: int
    identity: bytes
    signed_key: SignalPreKeyBundleSignedKey
    one_time_key: SignalPreKeyBundleOneTimeKey | None = None
    ratchet_key: bytes | None = None


@dataclass(frozen=True, slots=True)
class ParsedSignalMessage:
    """A parsed incoming Signal message envelope."""

    ratchet_pub_key: bytes
    counter: int
    ciphertext: bytes
    version_content_mac: bytes


@dataclass(frozen=True, slots=True)
class ParsedPreKeySignalMessage(ParsedSignalMessage):
    """A parsed pre-key message plus the X3DH handshake context."""

    remote: SignalPeer
    session_base_key: bytes
    local_signed_pre_key_id: int
    local_one_time_key_id: int | None


@dataclass(frozen=True, slots=True)
class SenderMessageKey:
    """One cached sender-key message seed."""

    iteration: int
    seed: bytes


@dataclass(frozen=True, slots=True)
class SenderKeyRecord:
    """A group sender-key chain with its signing key."""

    group_id: str
    sender: SignalAddress
    key_id: int
    iteration: int
    chain_key: bytes
    signing_public_key: bytes
    signing_private_key: bytes | None = None
    unused_message_keys: tuple[SenderMessageKey, ...] | None = None


@dataclass(frozen=True, slots=True)
class SenderKeyDistributionRecord:
    """Bookkeeping for a distributed sender key."""

    group_id: str
    sender: SignalAddress
    key_id: int
    timestamp_ms: int
