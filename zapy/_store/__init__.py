"""Store internals (mirrors ``src/store/``).

Per-domain locks, read-through caches, no-op stores and the store factory
live here; the contracts and in-memory backends live in the sibling
``contracts`` and ``memory`` packages.
"""

from __future__ import annotations

from zapy._store.cache import (
    IdleExpiry,
    IdleExpiryIndex,
    IdleSweepClock,
    destroy_if_supported,
    resolve_idle_sweep_period_ms,
)
from zapy._store.cache.identity import with_identity_cache
from zapy._store.cache.privacy_token import with_privacy_token_cache
from zapy._store.cache.sender_key import with_sender_key_cache
from zapy._store.cache.session import with_session_cache
from zapy._store.create_store import (
    WaCacheLayerOptions,
    WaCreateStoreOptions,
    WaMemoryCacheTtlMs,
    WaStore,
    WaStoreBackend,
    WaStoreMemoryLimitSelection,
    WaStoreMemoryOptions,
    WaStoreSession,
    create_store,
)
from zapy._store.locks import (
    WaAppStateLock,
    WaAuthLock,
    WaContactLock,
    WaDeviceListLock,
    WaGroupMetadataLock,
    WaIdentityLock,
    WaMessageLock,
    WaMessageSecretLock,
    WaPreKeyLock,
    WaPrivacyTokenLock,
    WaRetryLock,
    WaSenderKeyLock,
    WaSessionLock,
    WaSignalLock,
    WaThreadLock,
)
from zapy._store.noop import (
    NOOP_CHAT_METADATA_STORE,
    NOOP_CONTACT_STORE,
    NOOP_DEVICE_LIST_STORE,
    NOOP_GROUP_METADATA_STORE,
    NOOP_MESSAGE_SECRET_STORE,
    NOOP_MESSAGE_STORE,
    NOOP_RETRY_STORE,
    NOOP_THREAD_STORE,
    NoopChatMetadataStore,
    NoopContactStore,
    NoopDeviceListStore,
    NoopGroupMetadataStore,
    NoopMessageSecretStore,
    NoopMessageStore,
    NoopRetryStore,
    NoopThreadStore,
)

__all__ = [
    "IdleExpiry",
    "IdleExpiryIndex",
    "IdleSweepClock",
    "NOOP_CHAT_METADATA_STORE",
    "NOOP_CONTACT_STORE",
    "NOOP_DEVICE_LIST_STORE",
    "NOOP_GROUP_METADATA_STORE",
    "NOOP_MESSAGE_SECRET_STORE",
    "NOOP_MESSAGE_STORE",
    "NOOP_RETRY_STORE",
    "NOOP_THREAD_STORE",
    "NoopChatMetadataStore",
    "NoopContactStore",
    "NoopDeviceListStore",
    "NoopGroupMetadataStore",
    "NoopMessageSecretStore",
    "NoopMessageStore",
    "NoopRetryStore",
    "NoopThreadStore",
    "WaAppStateLock",
    "WaAuthLock",
    "WaCacheLayerOptions",
    "WaContactLock",
    "WaCreateStoreOptions",
    "WaDeviceListLock",
    "WaGroupMetadataLock",
    "WaIdentityLock",
    "WaMemoryCacheTtlMs",
    "WaMessageLock",
    "WaMessageSecretLock",
    "WaPreKeyLock",
    "WaPrivacyTokenLock",
    "WaRetryLock",
    "WaSenderKeyLock",
    "WaSessionLock",
    "WaSignalLock",
    "WaStore",
    "WaStoreBackend",
    "WaStoreMemoryLimitSelection",
    "WaStoreMemoryOptions",
    "WaStoreSession",
    "WaThreadLock",
    "create_store",
    "destroy_if_supported",
    "resolve_idle_sweep_period_ms",
    "with_identity_cache",
    "with_privacy_token_cache",
    "with_sender_key_cache",
    "with_session_cache",
]
