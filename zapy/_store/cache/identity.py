"""Read-through/write-through identity cache (mirrors ``identity.cache.ts``).

Remote identities are read alongside sessions on the send path, so caching
them complements :func:`with_session_cache`. Identities are overwritten on
re-establishment, so a peer's key change propagates through write-through.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Protocol

from zapy._store.cache import IdleExpiry, IdleExpiryIndex, destroy_if_supported
from zapy._store.contracts.identity import WaIdentityStore
from zapy._store.memory.identity import WaIdentityMemoryStore


class _IdleIdentityMemoryStore(WaIdentityMemoryStore):
    """Identity L1 with idle expiry; hits keep access order, cap evicts LRU."""

    def __init__(
        self, max_remote_identities: int | float | None, expiry: IdleExpiry
    ) -> None:
        super().__init__(max_remote_identities)
        # Same protected map the TS subclass tracks; hooks drive the index.
        self._idle = IdleExpiryIndex(self._remote_identities, expiry)

    def detach(self) -> None:
        """Stop sweeping; the entries stay until the owner clears them."""
        self._idle.detach()

    def on_entry_access(self, key: str) -> None:
        self._idle.touch(key)

    def on_entry_remove(self, key: str) -> None:
        self._idle.delete(key)

    def on_entries_clear(self) -> None:
        self._idle.clear()


class _IdentityCache(WaIdentityStore):
    def __init__(
        self,
        backend: WaIdentityStore,
        max_entries: int | float | None,
        expiry: IdleExpiry | None,
    ) -> None:
        self._backend = backend
        if expiry is not None:
            self._l1: WaIdentityMemoryStore = _IdleIdentityMemoryStore(
                max_entries, expiry
            )
        else:
            self._l1 = WaIdentityMemoryStore(max_entries)
        self._generation = 0

    async def get_remote_identity(self, address: Any) -> bytes | None:
        cached = await self._l1.get_remote_identity(address)
        if cached is not None:
            return cached
        gen = self._generation
        fetched = await self._backend.get_remote_identity(address)
        if (
            fetched is not None
            and gen == self._generation
            and await self._l1.get_remote_identity(address) is None
        ):
            await self._l1.set_remote_identity(address, fetched)
        return fetched

    async def get_remote_identities(
        self, addresses: Sequence[Any]
    ) -> Sequence[bytes | None]:
        cached = await self._l1.get_remote_identities(addresses)
        missing = [i for i, key in enumerate(cached) if key is None]
        if not missing:
            return cached
        gen = self._generation
        fetched = await self._backend.get_remote_identities(
            [addresses[i] for i in missing]
        )
        coherent = gen == self._generation
        result = list(cached)
        for j, i in enumerate(missing):
            key = fetched[j]
            result[i] = key
            if (
                key is not None
                and coherent
                and await self._l1.get_remote_identity(addresses[i]) is None
            ):
                await self._l1.set_remote_identity(addresses[i], key)
        return result

    async def set_remote_identity(self, address: Any, identity_key: bytes) -> None:
        self._generation += 1
        await self._backend.set_remote_identity(address, identity_key)
        await self._l1.set_remote_identity(address, identity_key)

    async def set_remote_identities(self, entries: Sequence[Any]) -> None:
        self._generation += 1
        await self._backend.set_remote_identities(entries)
        await self._l1.set_remote_identities(entries)

    async def clear(self) -> None:
        self._generation += 1
        await self._backend.clear()
        await self._l1.clear()

    async def destroy(self) -> None:
        if isinstance(self._l1, _IdleIdentityMemoryStore):
            self._l1.detach()
        await self._l1.clear()
        await destroy_if_supported(self._backend)


class IdentityCacheStore(WaIdentityStore, Protocol):
    """WaIdentityStore with the cache teardown lifecycle."""

    async def destroy(self) -> None: ...


def with_identity_cache(
    backend: WaIdentityStore,
    max_entries: int | float | None = None,
    expiry: IdleExpiry | None = None,
) -> IdentityCacheStore:
    """Read-through/write-through L1 in front of a persistent identity backend."""
    return _IdentityCache(backend, max_entries, expiry)
