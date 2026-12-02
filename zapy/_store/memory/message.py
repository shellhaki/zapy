"""In-memory message store (mirrors ``src/store/memory/message.store.ts``)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from zapy._util.coercion import resolve_positive
from zapy._util.collections import normalize_query_limit, set_bounded_map_entry

_DEFAULT_MAX_MESSAGES = 50_000
_DEFAULT_LIST_LIMIT = 50


@dataclass
class WaMessageMemoryStoreOptions:
    """Options for :class:`WaMessageMemoryStore`."""

    max_messages: int | float | None = None


class WaMessageMemoryStore:
    """Bounded in-memory message index keyed by message id."""

    def __init__(self, options: WaMessageMemoryStoreOptions | None = None) -> None:
        self._messages: dict[str, Any] = {}
        self._max_messages = resolve_positive(
            options.max_messages if options is not None else None,
            _DEFAULT_MAX_MESSAGES,
            "WaMessageMemoryStoreOptions.maxMessages",
        )

    async def upsert(self, record: Any) -> None:
        """Insert or replace ``record`` keyed by its id, evicting oldest first."""
        set_bounded_map_entry(self._messages, record.id, record, self._max_messages)

    async def upsert_batch(self, records: Sequence[Any]) -> None:
        """Insert or replace each record in order, evicting oldest first."""
        for record in records:
            set_bounded_map_entry(self._messages, record.id, record, self._max_messages)

    async def get_by_id(self, id: str) -> Any | None:
        """Return the record for ``id``, or ``None`` when absent."""
        return self._messages.get(id)

    async def list_by_thread(
        self,
        thread_jid: str,
        limit: int | float | None = None,
        before_timestamp_ms: int | float | None = None,
    ) -> list[Any]:
        """Newest-first records for ``thread_jid`` capped at ``limit`` (default 50)."""
        normalized_limit = normalize_query_limit(limit, _DEFAULT_LIST_LIMIT)
        records = [
            record
            for record in self._messages.values()
            if record.thread_jid == thread_jid
            and not (
                before_timestamp_ms is not None
                and (
                    record.timestamp_ms is None
                    or record.timestamp_ms >= before_timestamp_ms
                )
            )
        ]
        records.sort(
            key=lambda record: (
                record.timestamp_ms if record.timestamp_ms is not None else 0
            ),
            reverse=True,
        )
        del records[normalized_limit:]
        return records

    async def delete_by_id(self, id: str) -> int:
        """Remove ``id``; return 1 when something was removed, else 0."""
        if id in self._messages:
            del self._messages[id]
            return 1
        return 0

    async def clear(self) -> None:
        """Drop every stored message."""
        self._messages.clear()
