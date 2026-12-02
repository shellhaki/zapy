"""Retry store contract (mirrors ``src/store/contracts/retry.store.ts``)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True, slots=True)
class WaRetryRequesterStatus:
    """Delivery state of one retry requester."""

    eligible: bool
    delivered: bool


class WaRetryStore(Protocol):
    """Outbound retry/replay state (retry record types not ported yet)."""

    async def get_outbound_requester_status(
        self, message_id: str, requester_device_jid: str
    ) -> WaRetryRequesterStatus | None: ...
    async def get_ttl_ms(self) -> int | None: ...
    async def supports_raw_replay_payload(self) -> bool: ...
    async def destroy(self) -> None: ...
    async def upsert_outbound_message(self, record: Any) -> None: ...
    async def delete_outbound_message(self, message_id: str) -> int: ...
    async def get_outbound_message(self, message_id: str) -> Any | None: ...
    async def update_outbound_message_state(
        self, message_id: str, state: Any, updated_at_ms: int, expires_at_ms: int
    ) -> None: ...
    async def mark_outbound_requester_delivered(
        self,
        message_id: str,
        requester_device_jid: str,
        updated_at_ms: int,
        expires_at_ms: int,
    ) -> None: ...
    async def increment_inbound_counter(
        self,
        message_id: str,
        requester_jid: str,
        updated_at_ms: int,
        expires_at_ms: int,
    ) -> int: ...
    async def cleanup_expired(self, now_ms: int) -> int: ...
    async def clear(self) -> None: ...
