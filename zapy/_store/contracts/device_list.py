"""Device-list store contract (mirrors ``src/store/contracts/device-list.store.ts``)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class WaDeviceListSnapshot:
    """Cached companion-device list for one user."""

    user_jid: str
    device_jids: Sequence[str]
    updated_at_ms: int
    alt_user_jid: str | None = None


class WaDeviceListStore(Protocol):
    """Cached per-user device lists."""

    async def destroy(self) -> None: ...
    async def upsert_user_devices_batch(
        self, snapshots: Sequence[WaDeviceListSnapshot]
    ) -> None: ...
    async def get_user_devices_batch(
        self, user_jids: Sequence[str], now_ms: int | None = None
    ) -> Sequence[WaDeviceListSnapshot | None]: ...
    async def find_by_any_user_jid(
        self, jid: str, now_ms: int | None = None
    ) -> WaDeviceListSnapshot | None: ...
    async def delete_user_devices(self, user_jid: str) -> int: ...
    async def cleanup_expired(self, now_ms: int) -> int: ...
    async def clear(self) -> None: ...
