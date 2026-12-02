"""In-memory group-metadata store (mirrors ``group-metadata.store.ts``).

Snapshots expire lazily on read plus an explicit ``cleanup_expired`` sweep;
there is no background timer. ``destroy`` only drops cached state.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Any

from zapy._store.contracts.group_metadata import WaGroupMetadataSnapshot
from zapy._util.coercion import resolve_positive
from zapy._util.collections import set_bounded_map_entry

_DEFAULT_TTL_MS = 5 * 60 * 1000
_DEFAULT_MAX_GROUPS = 4_096


@dataclass(frozen=True, slots=True)
class WaGroupMetadataMemoryStoreRecord(WaGroupMetadataSnapshot):
    """Stored snapshot plus the expiry assigned at write time."""

    expires_at_ms: int | float = 0


@dataclass(frozen=True, slots=True)
class WaGroupMetadataMemoryStoreOptions:
    """Bounds and logger for :class:`WaGroupMetadataMemoryStore`."""

    max_groups: int | None = None
    logger: Any = None


def _now_ms() -> int:
    return int(time.time() * 1000)


class WaGroupMetadataMemoryStore:
    """In-memory group metadata with TTL expiry."""

    def __init__(
        self,
        ttl_ms: int | float = _DEFAULT_TTL_MS,
        options: WaGroupMetadataMemoryStoreOptions | None = None,
    ) -> None:
        if (
            isinstance(ttl_ms, bool)
            or not isinstance(ttl_ms, (int, float))
            or not math.isfinite(ttl_ms)
            or ttl_ms <= 0
        ):
            raise ValueError("groupMetadata ttlMs must be a positive finite number")
        resolved = (
            options if options is not None else WaGroupMetadataMemoryStoreOptions()
        )
        self._records: dict[str, WaGroupMetadataMemoryStoreRecord] = {}
        self._ttl_ms = ttl_ms
        self._max_groups = resolve_positive(
            resolved.max_groups,
            _DEFAULT_MAX_GROUPS,
            "WaGroupMetadataMemoryStoreOptions.maxGroups",
        )
        self._logger = resolved.logger
        self._capacity_warned = False

    def _warn_capacity(self) -> None:
        if self._capacity_warned or self._logger is None:
            return
        self._capacity_warned = True
        self._logger.warn(
            "group metadata store at capacity, evicting oldest",
            {"max": self._max_groups},
        )

    async def upsert_group_metadata(self, snapshot: WaGroupMetadataSnapshot) -> None:
        set_bounded_map_entry(
            self._records,
            snapshot.group_jid,
            WaGroupMetadataMemoryStoreRecord(
                group_jid=snapshot.group_jid,
                participants=snapshot.participants,
                updated_at_ms=snapshot.updated_at_ms,
                ephemeral=snapshot.ephemeral,
                ephemeral_trigger=snapshot.ephemeral_trigger,
                expires_at_ms=snapshot.updated_at_ms + self._ttl_ms,
            ),
            self._max_groups,
            lambda _key, _value: self._warn_capacity(),
        )

    async def get_group_metadata(
        self, group_jid: str, now_ms: int | float | None = None
    ) -> WaGroupMetadataSnapshot | None:
        record = self._records.get(group_jid)
        if record is None:
            return None
        now = _now_ms() if now_ms is None else now_ms
        if record.expires_at_ms <= now:
            del self._records[group_jid]
            return None
        return record

    async def delete_group_metadata(self, group_jid: str) -> int:
        if group_jid in self._records:
            del self._records[group_jid]
            return 1
        return 0

    async def cleanup_expired(self, now_ms: int | float) -> int:
        removed = 0
        for group_jid, record in list(self._records.items()):
            if record.expires_at_ms > now_ms:
                continue
            del self._records[group_jid]
            removed += 1
        return removed

    async def clear(self) -> None:
        self._records.clear()

    async def destroy(self) -> None:
        await self.clear()
