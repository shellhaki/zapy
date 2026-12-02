"""Envelope parsing plus pre-key loaders (mirrors ``SignalSerializer.ts``)."""

from __future__ import annotations

from zapy._crypto.core.keys import read_versioned_content, to_serialized_pub_key
from zapy._proto import WAProto_pb2
from zapy._signal.session import (
    SIGNAL_MAC_SIZE,
    SIGNAL_VERSION,
    ParsedPreKeySignalMessage,
    ParsedSignalMessage,
    SignalPeer,
)
from zapy._signal.types import PreKeyRecord, SignedPreKeyRecord
from zapy._store.contracts.pre_key import WaPreKeyStore
from zapy._store.contracts.signal import WaSignalStore


def deserialize_msg(
    version_content_mac: bytes | bytearray,
) -> ParsedSignalMessage:
    """Parse a versioned ``SignalMessage`` envelope, checking field presence."""
    content = read_versioned_content(
        bytes(version_content_mac), SIGNAL_VERSION, SIGNAL_MAC_SIZE
    )
    parsed = WAProto_pb2.SignalMessage.FromString(content)
    if (
        not parsed.HasField("ratchetKey")
        or not parsed.HasField("counter")
        or not parsed.HasField("ciphertext")
    ):
        raise ValueError("invalid signal message")
    return ParsedSignalMessage(
        ratchet_pub_key=to_serialized_pub_key(bytes(parsed.ratchetKey)),
        counter=int(parsed.counter),
        ciphertext=bytes(parsed.ciphertext),
        version_content_mac=bytes(version_content_mac),
    )


def deserialize_pk_msg(
    version_content: bytes | bytearray,
) -> ParsedPreKeySignalMessage:
    """Parse a versioned ``PreKeySignalMessage`` envelope plus its inner message."""
    content = read_versioned_content(bytes(version_content), SIGNAL_VERSION, 0)
    parsed = WAProto_pb2.PreKeySignalMessage.FromString(content)
    if (
        not parsed.HasField("registrationId")
        or not parsed.HasField("signedPreKeyId")
        or not parsed.HasField("baseKey")
        or not parsed.HasField("identityKey")
        or not parsed.HasField("message")
    ):
        raise ValueError("invalid prekey signal message")
    signal = deserialize_msg(bytes(parsed.message))
    return ParsedPreKeySignalMessage(
        ratchet_pub_key=signal.ratchet_pub_key,
        counter=signal.counter,
        ciphertext=signal.ciphertext,
        version_content_mac=signal.version_content_mac,
        remote=SignalPeer(
            reg_id=int(parsed.registrationId),
            pub_key=to_serialized_pub_key(bytes(parsed.identityKey)),
        ),
        session_base_key=to_serialized_pub_key(bytes(parsed.baseKey)),
        local_signed_pre_key_id=int(parsed.signedPreKeyId),
        local_one_time_key_id=int(parsed.preKeyId)
        if parsed.HasField("preKeyId")
        else None,
    )


async def require_signed_pre_key(
    store: WaSignalStore, key_id: int
) -> SignedPreKeyRecord:
    """Load a signed pre-key by id; throws when it is absent."""
    signed_pre_key = await store.get_signed_pre_key_by_id(key_id)
    if signed_pre_key is None:
        raise ValueError(f"signed prekey {key_id} not found")
    return signed_pre_key


async def require_pre_key(store: WaPreKeyStore, key_id: int) -> PreKeyRecord:
    """Load a one-time pre-key by id; throws when it is absent."""
    pre_key = await store.get_pre_key_by_id(key_id)
    if pre_key is None:
        raise ValueError(f"prekey {key_id} not found")
    return pre_key


__all__ = [
    "deserialize_msg",
    "deserialize_pk_msg",
    "require_pre_key",
    "require_signed_pre_key",
]
