"""Store contracts (mirrors ``src/store/contracts/``).

Every contract is a :class:`typing.Protocol`; backends live in the sibling
memory/sqlite/json packages. Import from here so call sites never depend on
a single domain module::

    from zapy._store.contracts import WaAuthStore, WaMessageStore
"""

from __future__ import annotations

from zapy._store.contracts.appstate import (
    AppStateCollectionName,
    WaAppStateCollectionStateUpdate,
    WaAppStateCollectionStoreState,
    WaAppStateCollectionVersion,
    WaAppStateStore,
    WaAppStateStoreData,
    WaAppStateSyncKey,
)
from zapy._store.contracts.auth import WaAuthStore
from zapy._store.contracts.chat_metadata import (
    WaChatMetadataSnapshot,
    WaChatMetadataStore,
)
from zapy._store.contracts.contact import WaContactStore, WaStoredContactRecord
from zapy._store.contracts.device_list import WaDeviceListSnapshot, WaDeviceListStore
from zapy._store.contracts.group_metadata import (
    WaGroupMetadataSnapshot,
    WaGroupMetadataStore,
)
from zapy._store.contracts.identity import WaIdentityStore
from zapy._store.contracts.message import WaMessageStore, WaStoredMessageRecord
from zapy._store.contracts.message_secret import (
    WaMessageSecretEntry,
    WaMessageSecretEntryWithId,
    WaMessageSecretStore,
)
from zapy._store.contracts.pre_key import WaPreKeyStore
from zapy._store.contracts.privacy_token import (
    WaPrivacyTokenStore,
    WaStoredPrivacyTokenRecord,
)
from zapy._store.contracts.retry import WaRetryRequesterStatus, WaRetryStore
from zapy._store.contracts.sender_key import WaGroupSenderKeyList, WaSenderKeyStore
from zapy._store.contracts.session import WaSessionStore
from zapy._store.contracts.signal import WaSignalStore
from zapy._store.contracts.thread import WaStoredThreadRecord, WaThreadStore

__all__ = [
    "AppStateCollectionName",
    "WaAppStateCollectionStateUpdate",
    "WaAppStateCollectionStoreState",
    "WaAppStateCollectionVersion",
    "WaAppStateStore",
    "WaAppStateStoreData",
    "WaAppStateSyncKey",
    "WaAuthStore",
    "WaChatMetadataSnapshot",
    "WaChatMetadataStore",
    "WaContactStore",
    "WaDeviceListSnapshot",
    "WaDeviceListStore",
    "WaGroupMetadataSnapshot",
    "WaGroupMetadataStore",
    "WaGroupSenderKeyList",
    "WaIdentityStore",
    "WaMessageSecretEntry",
    "WaMessageSecretEntryWithId",
    "WaMessageSecretStore",
    "WaMessageStore",
    "WaPreKeyStore",
    "WaPrivacyTokenStore",
    "WaRetryRequesterStatus",
    "WaRetryStore",
    "WaSenderKeyStore",
    "WaSessionStore",
    "WaSignalStore",
    "WaStoredContactRecord",
    "WaStoredMessageRecord",
    "WaStoredPrivacyTokenRecord",
    "WaStoredThreadRecord",
    "WaThreadStore",
]
