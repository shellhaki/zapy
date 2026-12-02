"""In-memory thread store (mirrors ``src/store/memory/thread.store.ts``)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from zapy._util.coercion import resolve_positive
from zapy._util.collections import normalize_query_limit, set_bounded_map_entry

_DEFAULT_MAX_THREADS = 10_000
_DEFAULT_LIST_LIMIT = 100


@dataclass
class WaThreadMemoryStoreOptions:
    """Options for :class:`WaThreadMemoryStore`."""

    max_threads: int | float | None = None


class WaThreadMemoryStore:
    """Bounded in-memory thread index keyed by thread JID."""

    def __init__(self, options: WaThreadMemoryStoreOptions | None = None) -> None:
        self._threads: dict[str, Any] = {}
        self._max_threads = resolve_positive(
            options.max_threads if options is not None else None,
            _DEFAULT_MAX_THREADS,
            "WaThreadMemoryStoreOptions.maxThreads",
        )

    async def upsert(self, record: Any) -> None:
        """Insert or replace ``record`` keyed by its JID, evicting oldest first."""
        set_bounded_map_entry(self._threads, record.jid, record, self._max_threads)

    async def upsert_batch(self, records: Sequence[Any]) -> None:
        """Insert or replace each record in order, evicting oldest first."""
        for record in records:
            set_bounded_map_entry(self._threads, record.jid, record, self._max_threads)

    async def get_by_jid(self, jid: str) -> Any | None:
        """Return the record for ``jid``, or ``None`` when absent."""
        return self._threads.get(jid)

    async def list(self, limit: int | float | None = None) -> list[Any]:
        """Insertion-order records capped at ``limit`` (default 100)."""
        normalized_limit = normalize_query_limit(limit, _DEFAULT_LIST_LIMIT)
        out: list[Any] = []
        for thread in self._threads.values():
            out.append(thread)
            if len(out) >= normalized_limit:
                break
        return out

    async def delete_by_jid(self, jid: str) -> int:
        """Remove ``jid``; return 1 when something was removed, else 0."""
        if jid in self._threads:
            del self._threads[jid]
            return 1
        return 0

    async def clear(self) -> None:
        """Drop every stored thread."""
        self._threads.clear()
