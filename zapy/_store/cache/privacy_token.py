"""Invalidate-on-write privacy-token cache (mirrors ``privacy-token.cache.ts``).

Unlike the signal caches this is invalidate-on-write, not write-through:
``upsert`` merges partial fields into the existing row on the backend, so
caching the partial incoming record would diverge from the backend's merged
result. Each upsert drops the L1 entry and the next read re-populates from
the merged backend truth.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

from zapy._store.cache import IdleExpiry, IdleExpiryIndex, destroy_if_supported
from zapy._store.contracts.privacy_token import (
    WaPrivacyTokenStore,
    WaStoredPrivacyTokenRecord,
)
from zapy._store.memory.privacy_token import WaPrivacyTokenMemoryStore


class _IdlePrivacyTokenMemoryStore(WaPrivacyTokenMemoryStore):
    """Privacy-token L1 with idle expiry; hits keep access order, cap evicts LRU."""

    def __init__(self, max_entries: int | float | None, expiry: IdleExpiry) -> None:
        super().__init__(max_entries)
        # Same protected map the TS subclass tracks; hooks drive the index.
        self._idle = IdleExpiryIndex(self._records, expiry)

    def detach(self) -> None:
        """Stop sweeping; the entries stay until the owner clears them."""
        self._idle.detach()

    def on_entry_access(self, jid: str) -> None:
        self._idle.touch(jid)

    def on_entry_remove(self, jid: str) -> None:
        self._idle.delete(jid)

    def on_entries_clear(self) -> None:
        self._idle.clear()


class _PrivacyTokenCache(WaPrivacyTokenStore):
    def __init__(
        self,
        backend: WaPrivacyTokenStore,
        max_entries: int | float | None,
        expiry: IdleExpiry | None,
    ) -> None:
        self._backend = backend
        if expiry is not None:
            self._l1: WaPrivacyTokenMemoryStore = _IdlePrivacyTokenMemoryStore(
                max_entries, expiry
            )
        else:
            self._l1 = WaPrivacyTokenMemoryStore(max_entries)
        self._generation = 0

    async def upsert(self, record: WaStoredPrivacyTokenRecord) -> None:
        self._generation += 1
        await self._backend.upsert(record)
        await self._l1.delete_by_jid(record.jid)

    async def upsert_batch(self, records: Sequence[WaStoredPrivacyTokenRecord]) -> None:
        self._generation += 1
        await self._backend.upsert_batch(records)
        for record in records:
            await self._l1.delete_by_jid(record.jid)

    async def get_by_jid(self, jid: str) -> WaStoredPrivacyTokenRecord | None:
        cached = await self._l1.get_by_jid(jid)
        if cached is not None:
            return cached
        gen = self._generation
        fetched = await self._backend.get_by_jid(jid)
        if (
            fetched is not None
            and gen == self._generation
            and await self._l1.get_by_jid(jid) is None
        ):
            await self._l1.upsert(fetched)
        return fetched

    async def delete_by_jid(self, jid: str) -> int:
        self._generation += 1
        deleted = await self._backend.delete_by_jid(jid)
        await self._l1.delete_by_jid(jid)
        return deleted

    async def clear(self) -> None:
        self._generation += 1
        await self._backend.clear()
        await self._l1.clear()

    async def destroy(self) -> None:
        if isinstance(self._l1, _IdlePrivacyTokenMemoryStore):
            self._l1.detach()
        await self._l1.clear()
        await destroy_if_supported(self._backend)


class PrivacyTokenCacheStore(WaPrivacyTokenStore, Protocol):
    """WaPrivacyTokenStore with the cache teardown lifecycle."""

    async def destroy(self) -> None: ...


def with_privacy_token_cache(
    backend: WaPrivacyTokenStore,
    max_entries: int | float | None = None,
    expiry: IdleExpiry | None = None,
) -> PrivacyTokenCacheStore:
    """Invalidate-on-write L1 in front of a persistent privacy-token backend."""
    return _PrivacyTokenCache(backend, max_entries, expiry)
