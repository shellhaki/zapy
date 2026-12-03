"""App-state sync shapes (mirrors ``src/appstate/types.ts``).

Collection names/states stay plain ``str`` (the runtime validates them via
:func:`zapy._appstate.utils.parse_collection_name`), matching the store
contract's ``AppStateCollectionName = str`` alias. Raw protobuf payloads are
kept as generated ``WAProto`` messages, mirroring the ``Proto.*`` aliases.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from zapy._proto import WAProto_pb2

AppStateCollectionName = str
"""One app-state collection wire name (e.g. ``"regular"``)."""

AppStateCollectionState = str
"""One app-state collection sync state (e.g. ``"success"``)."""

AppStateSyncKeyFingerprint = WAProto_pb2.Message.AppStateSyncKeyFingerprint
"""Generated fingerprint message (attribute access is ``Any``-typed)."""

SyncActionValue = WAProto_pb2.SyncActionValue
"""Generated mutation value message (attribute access is ``Any``-typed)."""


@dataclass(frozen=True, slots=True)
class WaAppStateSyncKey:
    """One app-state sync key (mirrors ``WaAppStateSyncKey``)."""

    key_id: bytes
    key_data: bytes
    timestamp: int
    fingerprint: Any = None


@dataclass(frozen=True, slots=True)
class WaAppStateCollectionVersion:
    """Versioned collection state with an index→value-MAC map."""

    version: int
    hash: bytes
    index_value_map: dict[str, bytes]


@dataclass(frozen=True, slots=True)
class WaAppStateStoreData:
    """Exported sync keys plus per-collection state."""

    keys: list[WaAppStateSyncKey] = field(default_factory=list)
    collections: dict[str, WaAppStateCollectionVersion] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class WaAppStateMutationInput:
    """One pending app-state mutation (``set`` carries ``value``)."""

    collection: str
    operation: str
    index: str
    value: Any = None
    version: int = 0
    timestamp: int = 0


@dataclass(frozen=True, slots=True)
class WaAppStateMutation:
    """One applied app-state mutation with its MACs and key."""

    collection: str
    operation: str
    source: str
    index: str
    value: Any | None
    version: int
    index_mac: bytes
    value_mac: bytes
    key_id: bytes
    timestamp: int


@dataclass(frozen=True, slots=True)
class WaAppStateCollectionSyncResult:
    """Sync outcome of one collection, with its mutations when present."""

    collection: str
    state: str
    version: int | None = None
    mutations: Sequence[WaAppStateMutation] | None = None


@dataclass(frozen=True, slots=True)
class WaAppStateSyncResult:
    """Per-collection result of an app-state sync round."""

    collections: Sequence[WaAppStateCollectionSyncResult] = ()


@dataclass(frozen=True, slots=True)
class WaAppStateMissingKeysEvent:
    """Key ids the server referenced that the store does not have."""

    key_ids: Sequence[bytes] = ()
    collections: Sequence[str] = ()


DownloadExternalBlob = Callable[[str, str, Any], Awaitable[bytes]]
"""``(collection, kind, reference) -> bytes`` snapshot/patch downloader."""

OnMissingKeys = Callable[[WaAppStateMissingKeysEvent], Awaitable[None]]
"""Callback invoked with keys the sync is blocked on."""


@dataclass(frozen=True, slots=True)
class WaAppStateSyncOptions:
    """Sync-round options: scope, pending mutations, blob downloads."""

    collections: Sequence[str] | None = None
    pending_mutations: Sequence[WaAppStateMutationInput] | None = None
    download_external_blob: DownloadExternalBlob | None = None
    timeout_ms: float | None = None
    on_missing_keys: OnMissingKeys | None = None


class WaAppStateMissingKeyError(Exception):
    """Sync blocked on an unknown key (mirrors ``WaAppStateMissingKeyError``)."""

    key_id: bytes | None
    collection: str

    def __init__(self, message: str, key_id: bytes | None, collection: str) -> None:
        super().__init__(message)
        self.key_id = key_id
        self.collection = collection
