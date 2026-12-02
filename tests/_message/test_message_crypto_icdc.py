"""Tests for ICDC metadata, the store-backed resolvers, and secret validation.

The oracle ships no test files for ``icdc.ts`` or the store-backed helpers in
``addon-crypto.ts``/``use-case-secret.ts``; these tests lock in the ported
behavior directly.
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from typing import Any

import pytest

from zapy._message.crypto.addon_crypto import (
    resolve_parent_message_secret,
    resolve_poll_option_names,
)
from zapy._message.crypto.icdc import (
    IcdcMeta,
    LocalIdentity,
    compute_device_key_hash,
    inject_device_list_metadata,
    resolve_icdc_meta,
)
from zapy._message.crypto.use_case_secret import (
    assert_message_secret,
    ensure_message_secret,
)
from zapy._proto import WAProto_pb2
from zapy._signal.types import SignalAddress
from zapy._store.contracts.message import WaStoredMessageRecord
from zapy._store.contracts.message_secret import (
    WaMessageSecretEntry,
    WaMessageSecretEntryWithId,
)


class FakeIdentityStore:
    """Minimal in-memory identity store keyed by ``(user, device)``."""

    def __init__(self, keys: dict[tuple[str, int], bytes] | None = None) -> None:
        self._keys = dict(keys or {})

    async def get_remote_identity(self, address: Any) -> bytes | None:
        return self._keys.get((address.user, address.device))

    async def get_remote_identities(
        self, addresses: Sequence[Any]
    ) -> Sequence[bytes | None]:
        return [self._keys.get((address.user, address.device)) for address in addresses]

    async def set_remote_identity(self, address: Any, identity_key: bytes) -> None:
        self._keys[(address.user, address.device)] = bytes(identity_key)

    async def set_remote_identities(self, entries: Sequence[Any]) -> None:
        for address, key in entries:
            self._keys[(address.user, address.device)] = bytes(key)

    async def clear(self) -> None:
        self._keys.clear()


class FakeMessageSecretStore:
    """Minimal in-memory message-secret store."""

    def __init__(self) -> None:
        self._entries: dict[str, WaMessageSecretEntry] = {}

    async def get(
        self, message_id: str, now_ms: int | None = None
    ) -> WaMessageSecretEntry | None:
        return self._entries.get(message_id)

    async def get_batch(
        self, message_ids: Sequence[str], now_ms: int | None = None
    ) -> Sequence[WaMessageSecretEntry | None]:
        return [self._entries.get(message_id) for message_id in message_ids]

    async def set(self, message_id: str, entry: WaMessageSecretEntry) -> None:
        self._entries[message_id] = entry

    async def set_batch(self, entries: Sequence[WaMessageSecretEntryWithId]) -> None:
        for item in entries:
            self._entries[item.message_id] = item.entry

    async def cleanup_expired(self, now_ms: int) -> int:
        return 0

    async def clear(self) -> None:
        self._entries.clear()

    async def destroy(self) -> None:
        self._entries.clear()


class FakeMessageStore:
    """Minimal in-memory message archive."""

    def __init__(self) -> None:
        self._records: dict[str, WaStoredMessageRecord] = {}

    async def upsert(self, record: WaStoredMessageRecord) -> None:
        self._records[record.id] = record

    async def upsert_batch(self, records: Sequence[WaStoredMessageRecord]) -> None:
        for record in records:
            self._records[record.id] = record

    async def get_by_id(self, id: str) -> WaStoredMessageRecord | None:
        return self._records.get(id)

    async def list_by_thread(
        self,
        thread_jid: str,
        limit: int | None = None,
        before_timestamp_ms: int | None = None,
    ) -> Sequence[WaStoredMessageRecord]:
        return [r for r in self._records.values() if r.thread_jid == thread_jid]

    async def delete_by_id(self, id: str) -> int:
        return 1 if self._records.pop(id, None) is not None else 0

    async def clear(self) -> None:
        self._records.clear()


def test_compute_device_key_hash_empty_and_lengths() -> None:
    assert compute_device_key_hash([]) == bytes(8)
    assert compute_device_key_hash([], hash_length=4) == bytes(4)
    hashed = compute_device_key_hash([bytes([1]) * 32, bytes([2]) * 32])
    assert len(hashed) == 8


def test_compute_device_key_hash_strips_serialized_prefix() -> None:
    raw = bytes([9]) * 32
    assert compute_device_key_hash([b"\x05" + raw]) == compute_device_key_hash([raw])


async def test_resolve_icdc_meta_empty_or_unknown_returns_none() -> None:
    store = FakeIdentityStore()
    assert await resolve_icdc_meta([], store, None) is None
    assert await resolve_icdc_meta(["1@s.whatsapp.net"], store, None) is None


async def test_resolve_icdc_meta_hashes_known_keys_with_fresh_timestamp() -> None:
    key_a = bytes([1]) * 32
    key_b = bytes([2]) * 32
    store = FakeIdentityStore({("551100000000", 0): key_a, ("551188888888", 5): key_b})
    updated_at_ms = int(time.time() * 1_000)
    meta = await resolve_icdc_meta(
        ["551100000000@s.whatsapp.net", "551188888888:5@s.whatsapp.net"],
        store,
        updated_at_ms,
    )
    assert meta is not None
    assert meta.key_hash == compute_device_key_hash([key_a, key_b])
    assert meta.timestamp == updated_at_ms // 1_000


async def test_resolve_icdc_meta_stale_timestamp_is_dropped() -> None:
    key = bytes([3]) * 32
    store = FakeIdentityStore({("551100000000", 0): key})
    stale_ms = int(time.time() * 1_000) - 31 * 24 * 60 * 60 * 1_000
    meta = await resolve_icdc_meta(["551100000000@s.whatsapp.net"], store, stale_ms)
    assert meta is not None
    assert meta.timestamp is None
    assert meta.key_hash == compute_device_key_hash([key])


async def test_resolve_icdc_meta_falls_back_to_local_identity() -> None:
    local_key = bytes([4]) * 32
    store = FakeIdentityStore()
    local = LocalIdentity(
        address=SignalAddress(user="551100000000", device=0, server="s.whatsapp.net"),
        pub_key=local_key,
    )
    meta = await resolve_icdc_meta(["551100000000@s.whatsapp.net"], store, None, local)
    assert meta is not None
    assert meta.key_hash == compute_device_key_hash([local_key])
    assert meta.timestamp is None


def test_inject_device_list_metadata_no_sides_returns_message() -> None:
    message = WAProto_pb2.Message(conversation="hi")
    assert inject_device_list_metadata(message, None, None) is message


def test_inject_device_list_metadata_attaches_hashes_and_version() -> None:
    message = WAProto_pb2.Message(conversation="hi")
    sender = IcdcMeta(key_hash=bytes([1]) * 8, timestamp=1_700_000_000)
    recipient = IcdcMeta(key_hash=bytes([2]) * 8, timestamp=None)
    out = inject_device_list_metadata(message, sender, recipient)
    assert out is not message
    assert out.conversation == "hi"
    assert (
        bytes(out.messageContextInfo.deviceListMetadata.senderKeyHash) == bytes([1]) * 8
    )
    assert out.messageContextInfo.deviceListMetadata.senderTimestamp == 1_700_000_000
    assert (
        bytes(out.messageContextInfo.deviceListMetadata.recipientKeyHash)
        == bytes([2]) * 8
    )
    assert out.messageContextInfo.deviceListMetadataVersion == 2


def test_assert_message_secret_validates_length() -> None:
    assert assert_message_secret(bytes(32)) == bytes(32)
    assert assert_message_secret(bytearray(32)) == bytes(32)
    with pytest.raises(ValueError, match=r"message secret must be 32 bytes \(got 3\)"):
        assert_message_secret(bytes(3))
    with pytest.raises(ValueError, match=r"custom must be 32 bytes \(got 3\)"):
        assert_message_secret(bytes(3), context="custom")


def test_ensure_message_secret_keeps_existing_and_generates_missing() -> None:
    existing = WAProto_pb2.Message(
        conversation="hi",
        messageContextInfo=WAProto_pb2.MessageContextInfo(
            messageSecret=bytes([7]) * 32
        ),
    )
    assert ensure_message_secret(existing) is existing

    bare = WAProto_pb2.Message(conversation="hi")
    filled = ensure_message_secret(bare)
    assert filled is not bare
    assert len(bytes(filled.messageContextInfo.messageSecret)) == 32
    assert filled.conversation == "hi"


async def test_resolve_parent_message_secret_prefers_cache_then_disk() -> None:
    secret_store = FakeMessageSecretStore()
    message_store = FakeMessageStore()
    cached = WaMessageSecretEntry(secret=bytes([1]) * 32, sender_jid="a@s.whatsapp.net")
    await secret_store.set("MSG-1", cached)
    assert (
        await resolve_parent_message_secret("MSG-1", secret_store, message_store)
        == cached
    )

    parent = WAProto_pb2.Message(
        conversation="parent",
        messageContextInfo=WAProto_pb2.MessageContextInfo(
            messageSecret=bytes([2]) * 32
        ),
    )
    await message_store.upsert(
        WaStoredMessageRecord(
            id="MSG-2",
            thread_jid="chat@s.whatsapp.net",
            from_me=False,
            sender_jid="551100000000@s.whatsapp.net",
            message_bytes=parent.SerializeToString(),
        )
    )
    recovered = await resolve_parent_message_secret(
        "MSG-2", secret_store, message_store
    )
    assert recovered == WaMessageSecretEntry(
        secret=bytes([2]) * 32, sender_jid="551100000000@s.whatsapp.net"
    )
    assert (
        await resolve_parent_message_secret("MISSING", secret_store, message_store)
        is None
    )


async def test_resolve_poll_option_names_maps_hashes_to_names() -> None:
    from zapy._crypto import sha256

    message_store = FakeMessageStore()
    options = ["alice", "bob"]
    poll = WAProto_pb2.Message(
        pollCreationMessage=WAProto_pb2.Message.PollCreationMessage(
            name="lunch?",
            options=[
                WAProto_pb2.Message.PollCreationMessage.Option(
                    optionName=name,
                    optionHash=sha256(name.encode("utf-8")).hex(),
                )
                for name in options
            ],
        )
    )
    await message_store.upsert(
        WaStoredMessageRecord(
            id="POLL-1",
            thread_jid="chat@s.whatsapp.net",
            from_me=False,
            message_bytes=poll.SerializeToString(),
        )
    )
    selected = [sha256(b"bob"), sha256(b"alice")]
    assert await resolve_poll_option_names(selected, "POLL-1", message_store) == [
        "bob",
        "alice",
    ]
    assert await resolve_poll_option_names([bytes(32)], "POLL-1", message_store) is None
    assert await resolve_poll_option_names(selected, "MISSING", message_store) is None
