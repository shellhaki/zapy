"""No-op mailbox/cache stores (mirrors ``src/store/noop.store.ts``).

Used for the mailbox domains (messages/threads/contacts) and the cache
domains (retry/group-metadata/chat-metadata/device-list/message-secret) when
the provider is ``'none'``: every read misses, every write is dropped, every
mutation count is zero.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from zapy._store.contracts.chat_metadata import (
    WaChatMetadataSnapshot,
    WaChatMetadataStore,
)
from zapy._store.contracts.contact import WaContactStore, WaStoredContactRecord
from zapy._store.contracts.device_list import (
    WaDeviceListSnapshot,
    WaDeviceListStore,
)
from zapy._store.contracts.group_metadata import (
    WaGroupMetadataSnapshot,
    WaGroupMetadataStore,
)
from zapy._store.contracts.message import WaMessageStore, WaStoredMessageRecord
from zapy._store.contracts.message_secret import (
    WaMessageSecretEntry,
    WaMessageSecretEntryWithId,
    WaMessageSecretStore,
)
from zapy._store.contracts.retry import WaRetryStore
from zapy._store.contracts.thread import WaThreadStore, WaStoredThreadRecord


class NoopMessageSecretStore(WaMessageSecretStore):
    """Drops secrets; every lookup misses."""

    async def get(
        self, message_id: str, now_ms: int | None = None
    ) -> WaMessageSecretEntry | None:
        return None

    async def get_batch(
        self, message_ids: Sequence[str], now_ms: int | None = None
    ) -> Sequence[WaMessageSecretEntry | None]:
        return [None] * len(list(message_ids))

    async def set(self, message_id: str, entry: WaMessageSecretEntry) -> None:
        return None

    async def set_batch(self, entries: Sequence[WaMessageSecretEntryWithId]) -> None:
        return None

    async def cleanup_expired(self, now_ms: int) -> int:
        return 0

    async def clear(self) -> None:
        return None

    async def destroy(self) -> None:
        return None


class NoopMessageStore(WaMessageStore):
    """Drops archived messages; every lookup misses."""

    async def upsert(self, record: WaStoredMessageRecord) -> None:
        return None

    async def upsert_batch(self, records: Sequence[WaStoredMessageRecord]) -> None:
        return None

    async def get_by_id(self, id: str) -> WaStoredMessageRecord | None:
        return None

    async def list_by_thread(
        self,
        thread_jid: str,
        limit: int | None = None,
        before_timestamp_ms: int | None = None,
    ) -> Sequence[WaStoredMessageRecord]:
        return []

    async def delete_by_id(self, id: str) -> int:
        return 0

    async def clear(self) -> None:
        return None


class NoopThreadStore(WaThreadStore):
    """Drops thread rows; every lookup misses."""

    async def upsert(self, record: WaStoredThreadRecord) -> None:
        return None

    async def upsert_batch(self, records: Sequence[WaStoredThreadRecord]) -> None:
        return None

    async def get_by_jid(self, jid: str) -> WaStoredThreadRecord | None:
        return None

    async def list(self, limit: int | None = None) -> Sequence[WaStoredThreadRecord]:
        return []

    async def delete_by_jid(self, jid: str) -> int:
        return 0

    async def clear(self) -> None:
        return None


class NoopContactStore(WaContactStore):
    """Drops contacts; every lookup misses."""

    async def upsert(self, record: WaStoredContactRecord) -> None:
        return None

    async def upsert_batch(self, records: Sequence[WaStoredContactRecord]) -> None:
        return None

    async def get_by_jid(self, jid: str) -> WaStoredContactRecord | None:
        return None

    async def get_by_phone_number(self, pn: str) -> WaStoredContactRecord | None:
        return None

    async def delete_by_jid(self, jid: str) -> int:
        return 0

    async def clear(self) -> None:
        return None


class NoopRetryStore(WaRetryStore):
    """Drops retry state; every lookup misses."""

    async def get_outbound_requester_status(
        self, message_id: str, requester_device_jid: str
    ) -> Any | None:
        return None

    async def get_ttl_ms(self) -> int | None:
        return None

    async def supports_raw_replay_payload(self) -> bool:
        return False

    async def destroy(self) -> None:
        return None

    async def upsert_outbound_message(self, record: Any) -> None:
        return None

    async def delete_outbound_message(self, message_id: str) -> int:
        return 0

    async def get_outbound_message(self, message_id: str) -> Any | None:
        return None

    async def update_outbound_message_state(
        self, message_id: str, state: Any, updated_at_ms: int, expires_at_ms: int
    ) -> None:
        return None

    async def mark_outbound_requester_delivered(
        self,
        message_id: str,
        requester_device_jid: str,
        updated_at_ms: int,
        expires_at_ms: int,
    ) -> None:
        return None

    async def increment_inbound_counter(
        self,
        message_id: str,
        requester_jid: str,
        updated_at_ms: int,
        expires_at_ms: int,
    ) -> int:
        return 0

    async def cleanup_expired(self, now_ms: int) -> int:
        return 0

    async def clear(self) -> None:
        return None


class NoopChatMetadataStore(WaChatMetadataStore):
    """Drops chat metadata; every lookup misses."""

    async def destroy(self) -> None:
        return None

    async def upsert_chat_metadata(self, snapshot: WaChatMetadataSnapshot) -> None:
        return None

    async def get_chat_metadata(
        self, chat_jid: str, now_ms: int | None = None
    ) -> WaChatMetadataSnapshot | None:
        return None

    async def delete_chat_metadata(self, chat_jid: str) -> int:
        return 0

    async def cleanup_expired(self, now_ms: int) -> int:
        return 0

    async def clear(self) -> None:
        return None


class NoopGroupMetadataStore(WaGroupMetadataStore):
    """Drops group metadata; every lookup misses."""

    async def destroy(self) -> None:
        return None

    async def upsert_group_metadata(self, snapshot: WaGroupMetadataSnapshot) -> None:
        return None

    async def get_group_metadata(
        self, group_jid: str, now_ms: int | None = None
    ) -> WaGroupMetadataSnapshot | None:
        return None

    async def delete_group_metadata(self, group_jid: str) -> int:
        return 0

    async def cleanup_expired(self, now_ms: int) -> int:
        return 0

    async def clear(self) -> None:
        return None


class NoopDeviceListStore(WaDeviceListStore):
    """Drops device lists; every lookup misses."""

    async def destroy(self) -> None:
        return None

    async def upsert_user_devices_batch(
        self, snapshots: Sequence[WaDeviceListSnapshot]
    ) -> None:
        return None

    async def get_user_devices_batch(
        self, user_jids: Sequence[str], now_ms: int | None = None
    ) -> Sequence[WaDeviceListSnapshot | None]:
        return [None] * len(list(user_jids))

    async def find_by_any_user_jid(
        self, jid: str, now_ms: int | None = None
    ) -> WaDeviceListSnapshot | None:
        return None

    async def delete_user_devices(self, user_jid: str) -> int:
        return 0

    async def cleanup_expired(self, now_ms: int) -> int:
        return 0

    async def clear(self) -> None:
        return None


NOOP_MESSAGE_SECRET_STORE = NoopMessageSecretStore()
NOOP_MESSAGE_STORE = NoopMessageStore()
NOOP_THREAD_STORE = NoopThreadStore()
NOOP_CONTACT_STORE = NoopContactStore()
NOOP_RETRY_STORE = NoopRetryStore()
NOOP_CHAT_METADATA_STORE = NoopChatMetadataStore()
NOOP_GROUP_METADATA_STORE = NoopGroupMetadataStore()
NOOP_DEVICE_LIST_STORE = NoopDeviceListStore()
