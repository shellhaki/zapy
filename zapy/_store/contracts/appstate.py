"""App-state store contract (mirrors ``src/store/contracts/appstate.store.ts``)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

AppStateCollectionName = str
"""App-state collection key (canonical enum lives in the Layer 12 appstate types)."""


@dataclass(frozen=True, slots=True)
class WaAppStateSyncKey:
    """One app-state sync key (canonical shape lives in Layer 12)."""

    key_id: bytes
    key_data: bytes
    timestamp: int
    fingerprint: Any = None


@dataclass(frozen=True, slots=True)
class WaAppStateCollectionVersion:
    """Exported collection state with a plain-dict index."""

    version: int
    hash: bytes
    index_value_map: dict[str, bytes]


@dataclass(frozen=True, slots=True)
class WaAppStateStoreData:
    """Export shape produced by ``export_data``."""

    keys: list[WaAppStateSyncKey]
    collections: dict[str, WaAppStateCollectionVersion]


@dataclass(frozen=True, slots=True)
class WaAppStateCollectionStoreState:
    """Persisted sync state of one app-state collection."""

    initialized: bool
    version: int
    hash: bytes
    index_value_map: Mapping[str, bytes]


@dataclass(frozen=True, slots=True)
class WaAppStateCollectionStateUpdate:
    """New sync state for one app-state collection."""

    collection: str
    version: int
    hash: bytes
    index_value_map: Mapping[str, bytes]


class WaAppStateStore(Protocol):
    """App-state sync keys and collection states (appstate types not ported yet)."""

    async def export_data(self) -> Any: ...
    async def upsert_sync_keys(self, keys: Sequence[Any]) -> int: ...
    async def get_sync_keys_batch(
        self, key_ids: Sequence[bytes]
    ) -> Sequence[Any | None]: ...
    async def get_sync_key_data(self, key_id: bytes) -> bytes | None: ...
    async def get_sync_key_data_batch(
        self, key_ids: Sequence[bytes]
    ) -> Sequence[bytes | None]: ...
    async def get_active_sync_key(self) -> Any | None: ...
    async def get_collection_state(
        self, collection: str
    ) -> WaAppStateCollectionStoreState: ...
    async def get_collection_states(
        self, collections: Sequence[str]
    ) -> Sequence[WaAppStateCollectionStoreState]: ...
    async def set_collection_states(
        self, updates: Sequence[WaAppStateCollectionStateUpdate]
    ) -> None: ...
    async def clear(self) -> None: ...
