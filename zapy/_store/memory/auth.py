"""In-memory auth store backend (mirrors ``src/store/memory/auth.store.ts``)."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from zapy._auth.types import WaAuthCredentials


class WaAuthMemoryStore:
    """Single-credential memory store. Nothing survives process exit."""

    def __init__(self) -> None:
        self._credentials: WaAuthCredentials | None = None

    async def load(self) -> WaAuthCredentials | None:
        return self._credentials

    async def save(self, credentials: WaAuthCredentials) -> None:
        self._credentials = credentials

    async def clear(self) -> None:
        self._credentials = None
