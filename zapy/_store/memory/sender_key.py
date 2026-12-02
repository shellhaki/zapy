"""In-memory sender-key backend (mirrors ``sender-key.store.ts``)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from zapy._store.contracts.sender_key import WaGroupSenderKeyList, WaSenderKeyStore
from zapy._store.memory.session import signal_address_key
from zapy._util.coercion import resolve_positive
from zapy._util.collections import set_bounded_map_entry

_DEFAULT_MAX_SENDER_KEYS = 8_192
_DEFAULT_MAX_SENDER_DISTRIBUTIONS = 8_192


def _make_key(group_id: str, sender: Any) -> str:
    return f"{group_id}|{signal_address_key(sender)}"


class SenderKeyMemoryStore(WaSenderKeyStore):
    """In-memory group sender keys and distributions with size bounds."""

    def __init__(
        self,
        max_sender_keys: int | float | None = None,
        max_sender_distributions: int | float | None = None,
    ) -> None:
        self._sender_keys: dict[str, Any] = {}
        self._sender_distributions: dict[str, Any] = {}
        self._max_sender_keys = resolve_positive(
            max_sender_keys,
            _DEFAULT_MAX_SENDER_KEYS,
            "WaSenderKeyMemoryStoreOptions.maxSenderKeys",
        )
        self._max_sender_distributions = resolve_positive(
            max_sender_distributions,
            _DEFAULT_MAX_SENDER_DISTRIBUTIONS,
            "WaSenderKeyMemoryStoreOptions.maxSenderDistributions",
        )

    async def upsert_sender_key(self, record: Any) -> None:
        key = _make_key(record.group_id, record.sender)
        set_bounded_map_entry(
            self._sender_keys,
            key,
            record,
            self._max_sender_keys,
            self._on_sender_key_evict,
        )
        self.on_entry_access(self._sender_keys, key)

    async def upsert_sender_key_distribution(self, record: Any) -> None:
        key = _make_key(record.group_id, record.sender)
        set_bounded_map_entry(
            self._sender_distributions,
            key,
            record,
            self._max_sender_distributions,
            self._on_distribution_evict,
        )
        self.on_entry_access(self._sender_distributions, key)

    async def upsert_sender_key_distributions(self, records: Sequence[Any]) -> None:
        for record in records:
            key = _make_key(record.group_id, record.sender)
            set_bounded_map_entry(
                self._sender_distributions,
                key,
                record,
                self._max_sender_distributions,
                self._on_distribution_evict,
            )
            self.on_entry_access(self._sender_distributions, key)

    async def get_group_sender_key_list(self, group_id: str) -> WaGroupSenderKeyList:
        sk_list = [
            record
            for record in self._sender_keys.values()
            if record.group_id == group_id
        ]
        sk_distrib_list = [
            record
            for record in self._sender_distributions.values()
            if record.group_id == group_id
        ]
        return WaGroupSenderKeyList(sk_list=sk_list, sk_distrib_list=sk_distrib_list)

    async def get_device_sender_key(self, group_id: str, sender: Any) -> Any | None:
        key = _make_key(group_id, sender)
        record = self._sender_keys.get(key)
        if record is None:
            return None
        self.on_entry_access(self._sender_keys, key)
        return record

    async def get_device_sender_key_distributions(
        self, group_id: str, senders: Sequence[Any]
    ) -> list[Any | None]:
        records: list[Any | None] = [None] * len(senders)
        for index, sender in enumerate(senders):
            key = _make_key(group_id, sender)
            record = self._sender_distributions.get(key)
            if record is None:
                records[index] = None
            else:
                self.on_entry_access(self._sender_distributions, key)
                records[index] = record
        return records

    async def delete_device_sender_key(
        self, target: Any, group_id: str | None = None
    ) -> int:
        deleted = 0
        deleted += self._delete_matching(self._sender_keys, target, group_id)
        deleted += self._delete_matching(self._sender_distributions, target, group_id)
        return deleted

    async def mark_forget_sender_key(
        self, group_id: str, participants: Sequence[Any]
    ) -> int:
        deleted = 0
        for participant in participants:
            deleted += self._delete_matching(self._sender_keys, participant, group_id)
            deleted += self._delete_matching(
                self._sender_distributions, participant, group_id
            )
        return deleted

    async def clear(self) -> None:
        self._sender_keys.clear()
        self._sender_distributions.clear()
        self.on_entries_clear()

    def on_entry_access(self, entries: dict[str, Any], key: str) -> None:
        """Runs with the map/key of every read hit and write."""

    def on_entry_remove(self, entries: dict[str, Any], key: str) -> None:
        """Runs with the map/key of every deleted/evicted entry."""

    def on_entries_clear(self) -> None:
        """Runs on clear. No-op unless overridden."""

    def _on_sender_key_evict(self, key: str, _value: Any) -> None:
        self.on_entry_remove(self._sender_keys, key)

    def _on_distribution_evict(self, key: str, _value: Any) -> None:
        self.on_entry_remove(self._sender_distributions, key)

    def _delete_matching(
        self, entries: dict[str, Any], target: Any, group_id: str | None
    ) -> int:
        deleted = 0
        target_address_key = signal_address_key(target)
        for key, record in list(entries.items()):
            same_group = True if not group_id else record.group_id == group_id
            same_address = signal_address_key(record.sender) == target_address_key
            if same_group and same_address:
                del entries[key]
                self.on_entry_remove(entries, key)
                deleted += 1
        return deleted
