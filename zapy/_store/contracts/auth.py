"""Auth store contract (mirrors ``src/store/contracts/auth.store.ts``)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from zapy._auth.types import WaAuthCredentials


class WaAuthStore(Protocol):
    """Persisted auth credentials (single record)."""

    async def load(self) -> WaAuthCredentials | None: ...
    async def save(self, credentials: WaAuthCredentials) -> None: ...
    async def clear(self) -> None: ...
