"""Chat-metadata store contract."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class WaChatMetadataSnapshot:
    """Protocol-derived per-chat state (history sync / ephemeral / context info)."""

    chat_jid: str
    updated_at_ms: int
    ephemeral_expiration: int | None = None
    ephemeral_setting_timestamp: int | None = None


class WaChatMetadataStore(Protocol):
    """Rebuildable protocol-derived per-chat state."""

    async def destroy(self) -> None: ...
    async def upsert_chat_metadata(self, snapshot: WaChatMetadataSnapshot) -> None: ...
    async def get_chat_metadata(
        self, chat_jid: str, now_ms: int | None = None
    ) -> WaChatMetadataSnapshot | None: ...
    async def delete_chat_metadata(self, chat_jid: str) -> int: ...
    async def cleanup_expired(self, now_ms: int) -> int: ...
    async def clear(self) -> None: ...
