"""In-memory store backends (mirrors ``src/store/memory/``)."""

from __future__ import annotations

from zapy._store.memory.appstate import WaAppStateMemoryStore
from zapy._store.memory.auth import WaAuthMemoryStore
from zapy._store.memory.chat_metadata import WaChatMetadataMemoryStore
from zapy._store.memory.contact import WaContactMemoryStore
from zapy._store.memory.device_list import WaDeviceListMemoryStore
from zapy._store.memory.group_metadata import WaGroupMetadataMemoryStore
from zapy._store.memory.identity import WaIdentityMemoryStore
from zapy._store.memory.message import WaMessageMemoryStore
from zapy._store.memory.message_secret import WaMessageSecretMemoryStore
from zapy._store.memory.pre_key import WaPreKeyMemoryStore
from zapy._store.memory.privacy_token import WaPrivacyTokenMemoryStore
from zapy._store.memory.retry import WaRetryMemoryStore
from zapy._store.memory.sender_key import SenderKeyMemoryStore
from zapy._store.memory.session import WaSessionMemoryStore, signal_address_key
from zapy._store.memory.signal import WaSignalMemoryStore
from zapy._store.memory.thread import WaThreadMemoryStore

__all__ = [
    "SenderKeyMemoryStore",
    "WaAppStateMemoryStore",
    "WaAuthMemoryStore",
    "WaChatMetadataMemoryStore",
    "WaContactMemoryStore",
    "WaDeviceListMemoryStore",
    "WaGroupMetadataMemoryStore",
    "WaIdentityMemoryStore",
    "WaMessageMemoryStore",
    "WaMessageSecretMemoryStore",
    "WaPreKeyMemoryStore",
    "WaPrivacyTokenMemoryStore",
    "WaRetryMemoryStore",
    "WaSessionMemoryStore",
    "WaSignalMemoryStore",
    "WaThreadMemoryStore",
    "signal_address_key",
]
