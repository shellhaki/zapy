"""Group-metadata store contract."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class WaGroupMetadataSnapshot:
    """Cached participant list plus disappearing-mode state for one group."""

    group_jid: str
    participants: Sequence[str]
    updated_at_ms: int
    ephemeral: int | None = None
    ephemeral_trigger: int | None = None


class WaGroupMetadataStore(Protocol):
    """Cached per-group metadata."""

    async def destroy(self) -> None: ...
    async def upsert_group_metadata(
        self, snapshot: WaGroupMetadataSnapshot
    ) -> None: ...
    async def get_group_metadata(
        self, group_jid: str, now_ms: int | None = None
    ) -> WaGroupMetadataSnapshot | None: ...
    async def delete_group_metadata(self, group_jid: str) -> int: ...
    async def cleanup_expired(self, now_ms: int) -> int: ...
    async def clear(self) -> None: ...
