"""Message archive store contract (mirrors ``src/store/contracts/message.store.ts``)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class WaStoredMessageRecord:
    """One archived message row."""

    id: str
    thread_jid: str
    from_me: bool
    sender_jid: str | None = None
    participant_jid: str | None = None
    timestamp_ms: int | None = None
    message_bytes: bytes | None = None


class WaMessageStore(Protocol):
    """Durable per-thread message archive."""

    async def upsert(self, record: WaStoredMessageRecord) -> None: ...
    async def upsert_batch(self, records: Sequence[WaStoredMessageRecord]) -> None: ...
    async def get_by_id(self, id: str) -> WaStoredMessageRecord | None: ...
    async def list_by_thread(
        self,
        thread_jid: str,
        limit: int | None = None,
        before_timestamp_ms: int | None = None,
    ) -> Sequence[WaStoredMessageRecord]: ...
    async def delete_by_id(self, id: str) -> int: ...
    async def clear(self) -> None: ...
