"""Read-through/write-through session cache (mirrors ``session.cache.ts``).

Reuses :class:`WaSessionMemoryStore` as the bounded L1 so repeated reads of
the same peer skip the backend round-trip. A read only populates the L1 when
no mutation interleaved its backend fetch, so an in-flight read can never
resurrect a concurrently deleted entry; misses are never cached.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Protocol

from zapy._store.cache import IdleExpiry, IdleExpiryIndex, destroy_if_supported
from zapy._store.contracts.session import WaSessionStore
from zapy._store.memory.session import WaSessionMemoryStore


class _IdleSessionMemoryStore(WaSessionMemoryStore):
    """Session L1 with idle expiry; hits keep access order, cap evicts LRU."""

    def __init__(self, max_sessions: int | float | None, expiry: IdleExpiry) -> None:
        super().__init__(max_sessions)
        # Same protected map the TS subclass tracks; hooks drive the index.
        self._idle = IdleExpiryIndex(self._signal_sessions, expiry)

    def detach(self) -> None:
        """Stop sweeping; the entries stay until the owner clears them."""
        self._idle.detach()

    def on_entry_access(self, key: str) -> None:
        self._idle.touch(key)

    def on_entry_remove(self, key: str) -> None:
        self._idle.delete(key)

    def on_entries_clear(self) -> None:
        self._idle.clear()


class _SessionCache(WaSessionStore):
    def __init__(
        self,
        backend: WaSessionStore,
        max_entries: int | float | None,
        expiry: IdleExpiry | None,
    ) -> None:
        self._backend = backend
        if expiry is not None:
            self._l1: WaSessionMemoryStore = _IdleSessionMemoryStore(
                max_entries, expiry
            )
        else:
            self._l1 = WaSessionMemoryStore(max_entries)
        self._generation = 0

    async def has_session(self, address: Any) -> bool:
        if await self._l1.has_session(address):
            return True
        return await self._backend.has_session(address)

    async def has_sessions(self, addresses: Sequence[Any]) -> Sequence[bool]:
        return await self._backend.has_sessions(addresses)

    async def get_session(self, address: Any) -> Any | None:
        cached = await self._l1.get_session(address)
        if cached is not None:
            return cached
        gen = self._generation
        fetched = await self._backend.get_session(address)
        if (
            fetched is not None
            and gen == self._generation
            and await self._l1.get_session(address) is None
        ):
            await self._l1.set_session(address, fetched)
        return fetched

    async def get_sessions_batch(
        self, addresses: Sequence[Any]
    ) -> Sequence[Any | None]:
        cached = await self._l1.get_sessions_batch(addresses)
        missing = [i for i, record in enumerate(cached) if record is None]
        if not missing:
            return cached
        gen = self._generation
        fetched = await self._backend.get_sessions_batch(
            [addresses[i] for i in missing]
        )
        coherent = gen == self._generation
        result = list(cached)
        for j, i in enumerate(missing):
            record = fetched[j]
            result[i] = record
            if (
                record is not None
                and coherent
                and await self._l1.get_session(addresses[i]) is None
            ):
                await self._l1.set_session(addresses[i], record)
        return result

    async def set_session(self, address: Any, session: Any) -> None:
        self._generation += 1
        await self._backend.set_session(address, session)
        await self._l1.set_session(address, session)

    async def set_sessions_batch(self, entries: Sequence[Any]) -> None:
        self._generation += 1
        await self._backend.set_sessions_batch(entries)
        await self._l1.set_sessions_batch(entries)

    async def delete_session(self, address: Any) -> None:
        self._generation += 1
        await self._backend.delete_session(address)
        await self._l1.delete_session(address)

    async def clear(self) -> None:
        self._generation += 1
        await self._backend.clear()
        await self._l1.clear()

    async def destroy(self) -> None:
        if isinstance(self._l1, _IdleSessionMemoryStore):
            self._l1.detach()
        await self._l1.clear()
        await destroy_if_supported(self._backend)


class SessionCacheStore(WaSessionStore, Protocol):
    """WaSessionStore with the cache teardown lifecycle."""

    async def destroy(self) -> None: ...


def with_session_cache(
    backend: WaSessionStore,
    max_entries: int | float | None = None,
    expiry: IdleExpiry | None = None,
) -> SessionCacheStore:
    """Read-through/write-through L1 in front of a persistent session backend."""
    return _SessionCache(backend, max_entries, expiry)
