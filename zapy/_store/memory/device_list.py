"""In-memory device-list store (mirrors ``src/store/memory/device-list.store.ts``).

Snapshots expire lazily on read plus an explicit ``cleanup_expired`` sweep;
there is no background timer. ``destroy`` only drops cached state.
"""

from __future__ import annotations

import math
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from zapy._store.contracts.device_list import WaDeviceListSnapshot
from zapy._util.coercion import resolve_positive
from zapy._util.collections import set_bounded_map_entry

_DEFAULT_TTL_MS = 5 * 60 * 1000
_DEFAULT_MAX_USERS = 16_384


@dataclass(frozen=True, slots=True)
class WaDeviceListMemoryStoreRecord(WaDeviceListSnapshot):
    """Stored snapshot plus the expiry assigned at write time."""

    expires_at_ms: int | float = 0


@dataclass(frozen=True, slots=True)
class WaDeviceListMemoryStoreOptions:
    """Bounds and logger for :class:`WaDeviceListMemoryStore`."""

    max_users: int | None = None
    logger: Any = None


def _now_ms() -> int:
    return int(time.time() * 1000)


class WaDeviceListMemoryStore:
    """In-memory per-user device lists with TTL expiry and an alt-JID index."""

    def __init__(
        self,
        ttl_ms: int | float = _DEFAULT_TTL_MS,
        options: WaDeviceListMemoryStoreOptions | None = None,
    ) -> None:
        if (
            isinstance(ttl_ms, bool)
            or not isinstance(ttl_ms, (int, float))
            or not math.isfinite(ttl_ms)
            or ttl_ms <= 0
        ):
            raise ValueError("device-list ttlMs must be a positive finite number")
        resolved = options if options is not None else WaDeviceListMemoryStoreOptions()
        self._records: dict[str, WaDeviceListMemoryStoreRecord] = {}
        self._alt_index: dict[str, str] = {}
        self._ttl_ms = ttl_ms
        self._max_users = resolve_positive(
            resolved.max_users,
            _DEFAULT_MAX_USERS,
            "WaDeviceListMemoryStoreOptions.maxUsers",
        )
        self._logger = resolved.logger
        self._capacity_warned = False

    def _warn_capacity(self) -> None:
        if self._capacity_warned or self._logger is None:
            return
        self._capacity_warned = True
        self._logger.warn(
            "device list store at capacity, evicting oldest",
            {"max": self._max_users},
        )

    def _read_live(
        self, user_jid: str, now_ms: int | float
    ) -> WaDeviceListSnapshot | None:
        record = self._records.get(user_jid)
        if record is None:
            return None
        if record.expires_at_ms <= now_ms:
            if record.alt_user_jid:
                self._alt_index.pop(record.alt_user_jid, None)
            del self._records[user_jid]
            return None
        return record

    async def upsert_user_devices_batch(
        self, snapshots: Sequence[WaDeviceListSnapshot]
    ) -> None:
        for snapshot in snapshots:
            previous = self._records.get(snapshot.user_jid)
            if previous is not None and (
                previous.alt_user_jid and previous.alt_user_jid != snapshot.alt_user_jid
            ):
                self._alt_index.pop(previous.alt_user_jid, None)
            set_bounded_map_entry(
                self._records,
                snapshot.user_jid,
                WaDeviceListMemoryStoreRecord(
                    user_jid=snapshot.user_jid,
                    device_jids=snapshot.device_jids,
                    updated_at_ms=snapshot.updated_at_ms,
                    alt_user_jid=snapshot.alt_user_jid,
                    expires_at_ms=snapshot.updated_at_ms + self._ttl_ms,
                ),
                self._max_users,
                lambda _key, _value: self._warn_capacity(),
            )
            if snapshot.alt_user_jid:
                self._alt_index[snapshot.alt_user_jid] = snapshot.user_jid

    async def get_user_devices_batch(
        self,
        user_jids: Sequence[str],
        now_ms: int | float | None = None,
    ) -> list[WaDeviceListSnapshot | None]:
        now = _now_ms() if now_ms is None else now_ms
        return [self._read_live(user_jid, now) for user_jid in user_jids]

    async def find_by_any_user_jid(
        self, jid: str, now_ms: int | float | None = None
    ) -> WaDeviceListSnapshot | None:
        now = _now_ms() if now_ms is None else now_ms
        direct = self._read_live(jid, now)
        if direct is not None:
            return direct
        primary = self._alt_index.get(jid)
        if primary is None:
            return None
        return self._read_live(primary, now)

    async def delete_user_devices(self, user_jid: str) -> int:
        record = self._records.get(user_jid)
        if record is None:
            return 0
        if record.alt_user_jid:
            self._alt_index.pop(record.alt_user_jid, None)
        del self._records[user_jid]
        return 1

    async def cleanup_expired(self, now_ms: int | float) -> int:
        removed = 0
        for user_jid, record in list(self._records.items()):
            if record.expires_at_ms > now_ms:
                continue
            if record.alt_user_jid:
                self._alt_index.pop(record.alt_user_jid, None)
            del self._records[user_jid]
            removed += 1
        return removed

    async def clear(self) -> None:
        self._records.clear()
        self._alt_index.clear()

    async def destroy(self) -> None:
        await self.clear()
