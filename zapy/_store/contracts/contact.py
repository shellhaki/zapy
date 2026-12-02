"""Contact store contract (mirrors ``src/store/contracts/contact.store.ts``)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class WaStoredContactRecord:
    """One cached contact row, stored LID-canonical when both forms are known."""

    jid: str
    last_updated_ms: int
    display_name: str | None = None
    push_name: str | None = None
    lid: str | None = None
    phone_number: str | None = None
    username: str | None = None


class WaContactStore(Protocol):
    """Cached address-book contacts with PN-form fallback lookup."""

    async def upsert(self, record: WaStoredContactRecord) -> None: ...
    async def upsert_batch(self, records: Sequence[WaStoredContactRecord]) -> None: ...
    async def get_by_jid(self, jid: str) -> WaStoredContactRecord | None: ...
    async def get_by_phone_number(self, pn: str) -> WaStoredContactRecord | None: ...
    async def delete_by_jid(self, jid: str) -> int: ...
    async def clear(self) -> None: ...
