"""Identity store contract (mirrors ``src/store/contracts/identity.store.ts``)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Protocol


class WaIdentityStore(Protocol):
    """Remote Signal identities keyed by address (``SignalAddress`` not ported yet)."""

    async def get_remote_identity(self, address: Any) -> bytes | None: ...
    async def get_remote_identities(
        self, addresses: Sequence[Any]
    ) -> Sequence[bytes | None]: ...
    async def set_remote_identity(self, address: Any, identity_key: bytes) -> None: ...
    async def set_remote_identities(self, entries: Sequence[Any]) -> None: ...
    async def clear(self) -> None: ...
