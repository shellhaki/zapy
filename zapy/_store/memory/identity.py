"""In-memory identity store backend (mirrors ``src/store/memory/identity.store.ts``)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from zapy._store.contracts.identity import WaIdentityStore
from zapy._store.memory.session import signal_address_key
from zapy._util.coercion import resolve_positive
from zapy._util.collections import set_bounded_map_entry

_DEFAULT_MAX_REMOTE_IDENTITIES = 8_192


class WaIdentityMemoryStore(WaIdentityStore):
    """In-memory remote Signal identities with a size bound."""

    def __init__(self, max_remote_identities: int | float | None = None) -> None:
        self._remote_identities: dict[str, bytes] = {}
        self._max_remote_identities = resolve_positive(
            max_remote_identities,
            _DEFAULT_MAX_REMOTE_IDENTITIES,
            "WaIdentityMemoryStoreOptions.maxRemoteIdentities",
        )

    async def get_remote_identity(self, address: Any) -> bytes | None:
        key = signal_address_key(address)
        identity_key = self._remote_identities.get(key)
        if identity_key is None:
            return None
        self.on_entry_access(key)
        return identity_key

    async def get_remote_identities(
        self, addresses: Sequence[Any]
    ) -> list[bytes | None]:
        result: list[bytes | None] = [None] * len(addresses)
        for index, address in enumerate(addresses):
            key = signal_address_key(address)
            identity_key = self._remote_identities.get(key)
            if identity_key is None:
                result[index] = None
            else:
                self.on_entry_access(key)
                result[index] = identity_key
        return result

    async def set_remote_identity(self, address: Any, identity_key: bytes) -> None:
        key = signal_address_key(address)
        set_bounded_map_entry(
            self._remote_identities,
            key,
            identity_key,
            self._max_remote_identities,
            self._on_evict,
        )
        self.on_entry_access(key)

    async def set_remote_identities(self, entries: Sequence[Any]) -> None:
        for entry in entries:
            key = signal_address_key(entry.address)
            set_bounded_map_entry(
                self._remote_identities,
                key,
                entry.identity_key,
                self._max_remote_identities,
                self._on_evict,
            )
            self.on_entry_access(key)

    async def clear(self) -> None:
        self._remote_identities.clear()
        self.on_entries_clear()

    def on_entry_access(self, key: str) -> None:
        """Runs with the key of every read hit and write. No-op unless overridden."""

    def on_entry_remove(self, key: str) -> None:
        """Runs with the key of every cap-evicted entry. No-op unless overridden."""

    def on_entries_clear(self) -> None:
        """Runs on clear. No-op unless overridden."""

    def _on_evict(self, key: str, _value: bytes) -> None:
        self.on_entry_remove(key)
