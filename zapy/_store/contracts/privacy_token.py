"""Privacy-token store contract."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class WaStoredPrivacyTokenRecord:
    """Cached privacy (tctoken / nonce) state for one JID."""

    jid: str
    updated_at_ms: int
    tc_token: bytes | None = None
    tc_token_timestamp: int | None = None
    tc_token_sender_timestamp: int | None = None
    nct_salt: bytes | None = None


class WaPrivacyTokenStore(Protocol):
    """Cached per-JID privacy tokens."""

    async def upsert(self, record: WaStoredPrivacyTokenRecord) -> None: ...
    async def upsert_batch(
        self, records: Sequence[WaStoredPrivacyTokenRecord]
    ) -> None: ...
    async def get_by_jid(self, jid: str) -> WaStoredPrivacyTokenRecord | None: ...
    async def delete_by_jid(self, jid: str) -> int: ...
    async def clear(self) -> None: ...
    async def destroy(self) -> None: ...
