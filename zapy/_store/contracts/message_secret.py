"""Message-secret store contract."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class WaMessageSecretEntry:
    """Newsletter message secret plus the sender that published it."""

    secret: bytes
    sender_jid: str


@dataclass(frozen=True, slots=True)
class WaMessageSecretEntryWithId:
    """One ``set_batch`` entry pairing a message id with its secret."""

    message_id: str
    entry: WaMessageSecretEntry


class WaMessageSecretStore(Protocol):
    """Per-message secrets for sealed newsletter-style messages."""

    async def get(
        self, message_id: str, now_ms: int | None = None
    ) -> WaMessageSecretEntry | None: ...
    async def get_batch(
        self, message_ids: Sequence[str], now_ms: int | None = None
    ) -> Sequence[WaMessageSecretEntry | None]: ...
    async def set(self, message_id: str, entry: WaMessageSecretEntry) -> None: ...
    async def set_batch(
        self, entries: Sequence[WaMessageSecretEntryWithId]
    ) -> None: ...
    async def cleanup_expired(self, now_ms: int) -> int: ...
    async def clear(self) -> None: ...
    async def destroy(self) -> None: ...
