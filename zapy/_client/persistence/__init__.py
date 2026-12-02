"""Inbound persistence surface (mirrors ``src/client/persistence/``)."""

from __future__ import annotations

from zapy._client.persistence.companion_host import (
    CompanionHostEpochState,
    CompanionHostPersistence,
    CompanionRecord,
    create_file_companion_host_persistence,
)
from zapy._client.persistence.ephemeral_setting import (
    WaEphemeralObserverOptions,
    WaPersistIncomingEphemeralSettingOptions,
    create_ephemeral_observer,
    normalize_ephemeral_setting_seconds,
    persist_incoming_ephemeral_setting,
)
from zapy._client.persistence.group_history import (
    WaGroupHistoryBundleEvent,
    WaGroupHistoryBundleInput,
    WaGroupHistoryDeps,
    process_group_history_bundle,
    run_group_history_bundle,
)
from zapy._client.persistence.history_blob import (
    WaHistoryBlobSource,
    WaHistoryBlobStream,
    WaMediaDecryptTransfer,
    download_history_blob,
    flush_pending_writes,
    open_history_blob_stream,
)
from zapy._client.persistence.history_sync import (
    CONVERSATION_FIELDS,
    HISTORY_SYNC_FIELDS,
    WaHistorySyncChunkEvent,
    WaHistorySyncChunkRef,
    WaHistorySyncDeps,
    WaHistorySyncPrivacyTokenConversation,
    process_history_sync_notification,
    run_history_sync_notification,
)
from zapy._client.persistence.mailbox import (
    WaPersistIncomingMailboxOptions,
    persist_incoming_mailbox_entities,
)
from zapy._client.persistence.write_behind_persistence import (
    WriteBehindDrainResult,
    WriteBehindPersistence,
    WriteBehindStores,
    WaWriteBehindOptions,
)

__all__: list[str] = [
    "CONVERSATION_FIELDS",
    "HISTORY_SYNC_FIELDS",
    "CompanionHostEpochState",
    "CompanionHostPersistence",
    "CompanionRecord",
    "WaEphemeralObserverOptions",
    "WaGroupHistoryBundleEvent",
    "WaGroupHistoryBundleInput",
    "WaGroupHistoryDeps",
    "WaHistoryBlobSource",
    "WaHistoryBlobStream",
    "WaHistorySyncChunkEvent",
    "WaHistorySyncChunkRef",
    "WaHistorySyncDeps",
    "WaHistorySyncPrivacyTokenConversation",
    "WaMediaDecryptTransfer",
    "WaPersistIncomingEphemeralSettingOptions",
    "WaPersistIncomingMailboxOptions",
    "WaWriteBehindOptions",
    "WriteBehindDrainResult",
    "WriteBehindPersistence",
    "WriteBehindStores",
    "create_ephemeral_observer",
    "create_file_companion_host_persistence",
    "download_history_blob",
    "flush_pending_writes",
    "normalize_ephemeral_setting_seconds",
    "open_history_blob_stream",
    "persist_incoming_ephemeral_setting",
    "persist_incoming_mailbox_entities",
    "process_group_history_bundle",
    "process_history_sync_notification",
    "run_group_history_bundle",
    "run_history_sync_notification",
]
