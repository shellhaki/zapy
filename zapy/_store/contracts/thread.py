"""Thread (chat archive) store contract."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class WaStoredThreadRecord:
    """One user-facing chat archive row."""

    jid: str
    name: str | None = None
    unread_count: int | None = None
    archived: bool | None = None
    pinned: int | None = None
    mute_end_ms: int | None = None
    marked_as_unread: bool | None = None
    ephemeral_expiration: int | None = None
    ephemeral_setting_timestamp: int | None = None


class WaThreadStore(Protocol):
    """User-facing chat archive (name, unread, archived, pinned, mute)."""

    async def upsert(self, record: WaStoredThreadRecord) -> None: ...
    async def upsert_batch(self, records: Sequence[WaStoredThreadRecord]) -> None: ...
    async def get_by_jid(self, jid: str) -> WaStoredThreadRecord | None: ...
    async def list(
        self, limit: int | None = None
    ) -> Sequence[WaStoredThreadRecord]: ...
    async def delete_by_jid(self, jid: str) -> int: ...
    async def clear(self) -> None: ...
