"""Read-through/write-through sender-key cache (mirrors ``sender-key.cache.ts``).

Only the point reads are cached. ``get_group_sender_key_list`` returns the
complete set for a group, which a partial point cache would under-report, so
it goes straight to the backend. Upserts replace the whole record (no merge),
so they are write-through; the sweep deletes run on the backend for the
authoritative count and then invalidate the matching L1 entries.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Protocol

from zapy._store.cache import IdleExpiry, IdleExpiryIndex, destroy_if_supported
from zapy._store.contracts.sender_key import WaGroupSenderKeyList, WaSenderKeyStore
from zapy._store.memory.sender_key import SenderKeyMemoryStore


class _IdleSenderKeyMemoryStore(SenderKeyMemoryStore):
    """Sender-key L1 with idle expiry; hits keep access order, caps evict LRU."""

    def __init__(self, max_entries: int | float | None, expiry: IdleExpiry) -> None:
        super().__init__(
            max_sender_keys=max_entries, max_sender_distributions=max_entries
        )
        # Same protected maps the TS subclass tracks; hooks drive the indexes.
        self._idle_sender_keys = IdleExpiryIndex(self._sender_keys, expiry)
        self._idle_distributions = IdleExpiryIndex(self._sender_distributions, expiry)

    def detach(self) -> None:
        """Stop sweeping; the entries stay until the owner clears them."""
        self._idle_sender_keys.detach()
        self._idle_distributions.detach()

    def on_entry_access(self, entries: dict[str, Any], key: str) -> None:
        self._index_for(entries).touch(key)

    def on_entry_remove(self, entries: dict[str, Any], key: str) -> None:
        self._index_for(entries).delete(key)

    def on_entries_clear(self) -> None:
        self._idle_sender_keys.clear()
        self._idle_distributions.clear()

    def _index_for(self, entries: dict[str, Any]) -> IdleExpiryIndex[str, Any]:
        if entries is self._sender_keys:
            return self._idle_sender_keys
        return self._idle_distributions


class _SenderKeyCache(WaSenderKeyStore):
    def __init__(
        self,
        backend: WaSenderKeyStore,
        max_entries: int | float | None,
        expiry: IdleExpiry | None,
    ) -> None:
        self._backend = backend
        if expiry is not None:
            self._l1: SenderKeyMemoryStore = _IdleSenderKeyMemoryStore(
                max_entries, expiry
            )
        else:
            self._l1 = SenderKeyMemoryStore(
                max_sender_keys=max_entries,
                max_sender_distributions=max_entries,
            )
        self._generation = 0

    async def upsert_sender_key(self, record: Any) -> None:
        self._generation += 1
        await self._backend.upsert_sender_key(record)
        await self._l1.upsert_sender_key(record)

    async def upsert_sender_key_distribution(self, record: Any) -> None:
        self._generation += 1
        await self._backend.upsert_sender_key_distribution(record)
        await self._l1.upsert_sender_key_distribution(record)

    async def upsert_sender_key_distributions(self, records: Sequence[Any]) -> None:
        self._generation += 1
        await self._backend.upsert_sender_key_distributions(records)
        await self._l1.upsert_sender_key_distributions(records)

    async def get_group_sender_key_list(self, group_id: str) -> WaGroupSenderKeyList:
        return await self._backend.get_group_sender_key_list(group_id)

    async def get_device_sender_key(self, group_id: str, sender: Any) -> Any | None:
        cached = await self._l1.get_device_sender_key(group_id, sender)
        if cached is not None:
            return cached
        gen = self._generation
        fetched = await self._backend.get_device_sender_key(group_id, sender)
        if (
            fetched is not None
            and gen == self._generation
            and await self._l1.get_device_sender_key(group_id, sender) is None
        ):
            await self._l1.upsert_sender_key(fetched)
        return fetched

    async def get_device_sender_key_distributions(
        self, group_id: str, senders: Sequence[Any]
    ) -> Sequence[Any | None]:
        cached = await self._l1.get_device_sender_key_distributions(group_id, senders)
        missing = [i for i, record in enumerate(cached) if record is None]
        if not missing:
            return cached
        gen = self._generation
        fetched = await self._backend.get_device_sender_key_distributions(
            group_id, [senders[i] for i in missing]
        )
        coherent = gen == self._generation
        result = list(cached)
        for j, i in enumerate(missing):
            record = fetched[j]
            result[i] = record
            if record is None or not coherent:
                continue
            (current,) = await self._l1.get_device_sender_key_distributions(
                group_id, [senders[i]]
            )
            if current is None:
                await self._l1.upsert_sender_key_distribution(record)
        return result

    async def delete_device_sender_key(
        self, target: Any, group_id: str | None = None
    ) -> int:
        self._generation += 1
        deleted = await self._backend.delete_device_sender_key(target, group_id)
        await self._l1.delete_device_sender_key(target, group_id)
        return deleted

    async def mark_forget_sender_key(
        self, group_id: str, participants: Sequence[Any]
    ) -> int:
        self._generation += 1
        deleted = await self._backend.mark_forget_sender_key(group_id, participants)
        await self._l1.mark_forget_sender_key(group_id, participants)
        return deleted

    async def clear(self) -> None:
        self._generation += 1
        await self._backend.clear()
        await self._l1.clear()

    async def destroy(self) -> None:
        if isinstance(self._l1, _IdleSenderKeyMemoryStore):
            self._l1.detach()
        await self._l1.clear()
        await destroy_if_supported(self._backend)


class SenderKeyCacheStore(WaSenderKeyStore, Protocol):
    """WaSenderKeyStore with the cache teardown lifecycle."""

    async def destroy(self) -> None: ...


def with_sender_key_cache(
    backend: WaSenderKeyStore,
    max_entries: int | float | None = None,
    expiry: IdleExpiry | None = None,
) -> SenderKeyCacheStore:
    """Read-through/write-through L1 in front of a persistent sender-key backend."""
    return _SenderKeyCache(backend, max_entries, expiry)
