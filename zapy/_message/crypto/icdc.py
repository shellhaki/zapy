"""Device-consistency (ICDC) metadata (mirrors ``src/message/crypto/icdc.ts``)."""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass

from zapy._crypto import sha256, to_raw_pub_key
from zapy._proto import WAProto_pb2
from zapy._signal.types import SignalAddress
from zapy._store.contracts.identity import WaIdentityStore

_ICDC_DEFAULT_HASH_LENGTH = 8
_ICDC_FRESHNESS_THRESHOLD_MS = 30 * 24 * 60 * 60 * 1_000
_DEVICE_LIST_METADATA_VERSION = 2

_MAX_SAFE_INTEGER = 2**53 - 1


@dataclass(frozen=True, slots=True)
class IcdcMeta:
    """Device-list key hash plus the optional freshness timestamp."""

    key_hash: bytes
    timestamp: int | None


@dataclass(frozen=True, slots=True)
class LocalIdentity:
    """This account's own Signal address and identity public key."""

    address: SignalAddress
    pub_key: bytes


def compute_device_key_hash(
    identity_keys: Sequence[bytes | bytearray], hash_length: int | None = None
) -> bytes:
    """Hash the set of device identity keys down to ``hash_length`` bytes."""
    length = _ICDC_DEFAULT_HASH_LENGTH if hash_length is None else hash_length
    if len(identity_keys) == 0:
        return bytes(length)
    raw_keys = [
        to_raw_pub_key(key) if len(key) == 33 else bytes(key) for key in identity_keys
    ]
    return sha256(raw_keys)[:length]


async def resolve_icdc_meta(
    device_jids: Sequence[str],
    identity_store: WaIdentityStore,
    updated_at_ms: int | None,
    local_identity: LocalIdentity | None = None,
    hash_length: int | None = None,
) -> IcdcMeta | None:
    """Resolve the ICDC metadata for one side of a device fanout.

    Returns ``None`` when there are no devices or no known identity keys.
    """
    if len(device_jids) == 0:
        return None
    addresses = [_parse_signal_address_from_jid(jid) for jid in device_jids]
    remote_keys: Sequence[bytes | None] = await identity_store.get_remote_identities(
        addresses
    )
    keys: list[bytes] = []
    for index, address in enumerate(addresses):
        key = remote_keys[index]
        if key is not None:
            keys.append(bytes(key))
        elif (
            local_identity is not None
            and address.user == local_identity.address.user
            and address.device == local_identity.address.device
        ):
            keys.append(bytes(local_identity.pub_key))
    if not keys:
        return None
    now_ms = time.time() * 1_000
    timestamp: int | None = None
    if (
        updated_at_ms is not None
        and now_ms - updated_at_ms < _ICDC_FRESHNESS_THRESHOLD_MS
    ):
        timestamp = updated_at_ms // 1_000
    return IcdcMeta(
        key_hash=compute_device_key_hash(keys, hash_length), timestamp=timestamp
    )


def inject_device_list_metadata(
    message: WAProto_pb2.Message,
    sender_icdc: IcdcMeta | None,
    recipient_icdc: IcdcMeta | None,
) -> WAProto_pb2.Message:
    """Attach ``deviceListMetadata`` to a copy of ``message``.

    Returns ``message`` unchanged when both sides are ``None``.
    """
    if sender_icdc is None and recipient_icdc is None:
        return message
    out = WAProto_pb2.Message()
    out.CopyFrom(message)
    context_info = out.messageContextInfo
    metadata = context_info.deviceListMetadata
    if sender_icdc is not None:
        metadata.senderKeyHash = sender_icdc.key_hash
        if sender_icdc.timestamp is not None:
            metadata.senderTimestamp = sender_icdc.timestamp
    if recipient_icdc is not None:
        metadata.recipientKeyHash = recipient_icdc.key_hash
        if recipient_icdc.timestamp is not None:
            metadata.recipientTimestamp = recipient_icdc.timestamp
    context_info.deviceListMetadataVersion = _DEVICE_LIST_METADATA_VERSION
    return out


def _parse_signal_address_from_jid(jid: str) -> SignalAddress:
    """Parse a JID into its ``{user, server, device}`` Signal address."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    server: str | None = jid[at_index + 1 :]
    colon_index = jid.find(":")
    if colon_index == -1 or colon_index > at_index:
        return SignalAddress(user=jid[:at_index], device=0, server=server)
    if colon_index >= at_index - 1:
        raise ValueError(f"invalid jid device: {jid}")
    device = 0
    for i in range(colon_index + 1, at_index):
        digit = ord(jid[i]) - 0x30
        if digit < 0 or digit > 9:
            raise ValueError(f"invalid jid device: {jid}")
        device = device * 10 + digit
        if device > _MAX_SAFE_INTEGER:
            raise ValueError(f"invalid jid device: {jid}")
    return SignalAddress(user=jid[:colon_index], device=device, server=server)
