"""In-memory app-state store (mirrors ``src/store/memory/appstate.store.ts``).

Sync keys are deduplicated by key id and collections are replaced wholesale
per update, each bounded independently.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from zapy._store.contracts.appstate import (
    AppStateCollectionName,
    WaAppStateCollectionStateUpdate,
    WaAppStateCollectionStoreState,
    WaAppStateCollectionVersion,
    WaAppStateStoreData,
    WaAppStateSyncKey,
)
from zapy._util.bytes import bytes_to_hex, uint8_equal
from zapy._util.coercion import resolve_positive
from zapy._util.collections import set_bounded_map_entry

_DEFAULT_MAX_SYNC_KEYS = 4_096
_DEFAULT_MAX_COLLECTION_ENTRIES = 50_000

APP_STATE_EMPTY_LT_HASH = bytes(128)
"""Empty hash (canonical constant lives in the Layer 12 appstate types)."""


@dataclass(frozen=True, slots=True)
class WaAppStateMemoryStoreOptions:
    """Bounds for :class:`WaAppStateMemoryStore`."""

    max_sync_keys: int | None = None
    max_collection_entries: int | None = None


def _key_device_id(key_id: bytes) -> int | None:
    return None if len(key_id) < 6 else (key_id[0] << 8) | key_id[1]


def _key_epoch(key_id: bytes) -> int:
    if len(key_id) < 6:
        return -1
    return key_id[2] * 16_777_216 + key_id[3] * 65_536 + key_id[4] * 256 + key_id[5]


def _pick_active_sync_key(
    keys: list[WaAppStateSyncKey],
) -> WaAppStateSyncKey | None:
    active: WaAppStateSyncKey | None = None
    for key in keys:
        if active is None:
            active = key
            continue
        current_epoch = _key_epoch(active.key_id)
        next_epoch = _key_epoch(key.key_id)
        if next_epoch > current_epoch:
            active = key
            continue
        if next_epoch < current_epoch:
            continue
        next_device_id = _key_device_id(key.key_id)
        current_device_id = _key_device_id(active.key_id)
        if (
            next_device_id is not None
            and current_device_id is not None
            and next_device_id < current_device_id
        ):
            active = key
    return active


class WaAppStateMemoryStore:
    """In-memory app-state sync keys and collection states."""

    def __init__(
        self,
        initial: WaAppStateStoreData | None = None,
        options: WaAppStateMemoryStoreOptions | None = None,
    ) -> None:
        resolved = options if options is not None else WaAppStateMemoryStoreOptions()
        self._keys: dict[str, WaAppStateSyncKey] = {}
        self._collections: dict[str, WaAppStateCollectionStoreState] = {}
        self._max_sync_keys = resolve_positive(
            resolved.max_sync_keys,
            _DEFAULT_MAX_SYNC_KEYS,
            "WaAppStateMemoryStoreOptions.maxSyncKeys",
        )
        self._max_collection_entries = resolve_positive(
            resolved.max_collection_entries,
            _DEFAULT_MAX_COLLECTION_ENTRIES,
            "WaAppStateMemoryStoreOptions.maxCollectionEntries",
        )
        if initial is not None:
            for key in initial.keys:
                set_bounded_map_entry(
                    self._keys,
                    bytes_to_hex(key.key_id),
                    key,
                    self._max_sync_keys,
                )
            for name, version in initial.collections.items():
                index_value_map: dict[str, bytes] = {}
                for index, value in version.index_value_map.items():
                    set_bounded_map_entry(
                        index_value_map,
                        index,
                        value,
                        self._max_collection_entries,
                    )
                self._collections[name] = WaAppStateCollectionStoreState(
                    initialized=True,
                    version=version.version,
                    hash=version.hash,
                    index_value_map=index_value_map,
                )

    async def export_data(self) -> WaAppStateStoreData:
        collections: dict[str, WaAppStateCollectionVersion] = {}
        for name, state in self._collections.items():
            collections[name] = WaAppStateCollectionVersion(
                version=state.version,
                hash=state.hash,
                index_value_map=dict(state.index_value_map),
            )
        return WaAppStateStoreData(
            keys=list(self._keys.values()), collections=collections
        )

    async def upsert_sync_keys(self, keys: Sequence[WaAppStateSyncKey]) -> int:
        inserted = 0
        for key in keys:
            key_hex = bytes_to_hex(key.key_id)
            existing = self._keys.get(key_hex)
            if existing is not None and uint8_equal(existing.key_data, key.key_data):
                continue
            set_bounded_map_entry(self._keys, key_hex, key, self._max_sync_keys)
            inserted += 1
        return inserted

    async def get_sync_keys_batch(
        self, key_ids: Sequence[bytes]
    ) -> list[WaAppStateSyncKey | None]:
        return [self._keys.get(bytes_to_hex(key_id)) for key_id in key_ids]

    async def get_sync_key_data(self, key_id: bytes) -> bytes | None:
        record = self._keys.get(bytes_to_hex(key_id))
        return record.key_data if record is not None else None

    async def get_sync_key_data_batch(
        self, key_ids: Sequence[bytes]
    ) -> list[bytes | None]:
        return [await self.get_sync_key_data(key_id) for key_id in key_ids]

    async def get_active_sync_key(self) -> WaAppStateSyncKey | None:
        return _pick_active_sync_key(list(self._keys.values()))

    async def get_collection_state(
        self, collection: AppStateCollectionName
    ) -> WaAppStateCollectionStoreState:
        state = self._collections.get(collection)
        if state is None:
            state = WaAppStateCollectionStoreState(
                initialized=False,
                version=0,
                hash=APP_STATE_EMPTY_LT_HASH,
                index_value_map={},
            )
            self._collections[collection] = state
        return state

    async def get_collection_states(
        self, collections: Sequence[AppStateCollectionName]
    ) -> list[WaAppStateCollectionStoreState]:
        return [await self.get_collection_state(name) for name in collections]

    async def set_collection_states(
        self, updates: Sequence[WaAppStateCollectionStateUpdate]
    ) -> None:
        for update in updates:
            index_value_map: dict[str, bytes] = {}
            for index, value in update.index_value_map.items():
                set_bounded_map_entry(
                    index_value_map,
                    index,
                    value,
                    self._max_collection_entries,
                )
            self._collections[update.collection] = WaAppStateCollectionStoreState(
                initialized=True,
                version=update.version,
                hash=update.hash,
                index_value_map=index_value_map,
            )

    async def clear(self) -> None:
        self._keys.clear()
        self._collections.clear()
