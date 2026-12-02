"""In-memory privacy-token backend (mirrors ``privacy-token.store.ts``)."""

from __future__ import annotations

from collections.abc import Sequence

from zapy._store.contracts.privacy_token import (
    WaPrivacyTokenStore,
    WaStoredPrivacyTokenRecord,
)
from zapy._util.coercion import resolve_positive
from zapy._util.collections import set_bounded_map_entry

_DEFAULT_MAX_ENTRIES = 10_000


class WaPrivacyTokenMemoryStore(WaPrivacyTokenStore):
    """In-memory per-JID privacy tokens with merge-on-upsert and a size bound."""

    def __init__(self, max_entries: int | float | None = None) -> None:
        self._records: dict[str, WaStoredPrivacyTokenRecord] = {}
        self._max_entries = resolve_positive(
            max_entries, _DEFAULT_MAX_ENTRIES, "WaPrivacyTokenMemoryStore.maxEntries"
        )

    async def upsert(self, record: WaStoredPrivacyTokenRecord) -> None:
        existing = self._records.get(record.jid)
        merged = (
            self._merge_record(existing, record) if existing is not None else record
        )
        set_bounded_map_entry(
            self._records, record.jid, merged, self._max_entries, self._on_evict
        )
        self.on_entry_access(record.jid)

    async def upsert_batch(self, records: Sequence[WaStoredPrivacyTokenRecord]) -> None:
        for record in records:
            existing = self._records.get(record.jid)
            merged = (
                self._merge_record(existing, record) if existing is not None else record
            )
            set_bounded_map_entry(
                self._records, record.jid, merged, self._max_entries, self._on_evict
            )
            self.on_entry_access(record.jid)

    async def get_by_jid(self, jid: str) -> WaStoredPrivacyTokenRecord | None:
        record = self._records.get(jid)
        if record is None:
            return None
        self.on_entry_access(jid)
        return record

    async def delete_by_jid(self, jid: str) -> int:
        if jid not in self._records:
            return 0
        del self._records[jid]
        self.on_entry_remove(jid)
        return 1

    async def clear(self) -> None:
        self._records.clear()
        self.on_entries_clear()

    async def destroy(self) -> None:
        await self.clear()

    def on_entry_access(self, jid: str) -> None:
        """Runs with the jid of every read hit and write. No-op unless overridden."""

    def on_entry_remove(self, jid: str) -> None:
        """Runs with the jid of every deleted/evicted record."""

    def on_entries_clear(self) -> None:
        """Runs on clear. No-op unless overridden."""

    def _on_evict(self, jid: str, _value: WaStoredPrivacyTokenRecord) -> None:
        self.on_entry_remove(jid)

    @staticmethod
    def _merge_record(
        existing: WaStoredPrivacyTokenRecord, incoming: WaStoredPrivacyTokenRecord
    ) -> WaStoredPrivacyTokenRecord:
        return WaStoredPrivacyTokenRecord(
            jid=incoming.jid,
            tc_token=incoming.tc_token
            if incoming.tc_token is not None
            else existing.tc_token,
            tc_token_timestamp=(
                incoming.tc_token_timestamp
                if incoming.tc_token_timestamp is not None
                else existing.tc_token_timestamp
            ),
            tc_token_sender_timestamp=(
                incoming.tc_token_sender_timestamp
                if incoming.tc_token_sender_timestamp is not None
                else existing.tc_token_sender_timestamp
            ),
            nct_salt=incoming.nct_salt
            if incoming.nct_salt is not None
            else existing.nct_salt,
            updated_at_ms=incoming.updated_at_ms,
        )
