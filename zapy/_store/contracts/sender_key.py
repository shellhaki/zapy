"""Sender-key store contract (mirrors ``src/store/contracts/sender-key.store.ts``)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True, slots=True)
class WaGroupSenderKeyList:
    """Sender keys plus distributions for one group."""

    sk_list: Sequence[Any] = field(default_factory=tuple)
    sk_distrib_list: Sequence[Any] = field(default_factory=tuple)


class WaSenderKeyStore(Protocol):
    """Group sender keys and distributions (sender-key records not ported yet)."""

    async def upsert_sender_key(self, record: Any) -> None: ...
    async def upsert_sender_key_distribution(self, record: Any) -> None: ...
    async def upsert_sender_key_distributions(self, records: Sequence[Any]) -> None: ...
    async def get_group_sender_key_list(
        self, group_id: str
    ) -> WaGroupSenderKeyList: ...
    async def get_device_sender_key(self, group_id: str, sender: Any) -> Any | None: ...
    async def get_device_sender_key_distributions(
        self, group_id: str, senders: Sequence[Any]
    ) -> Sequence[Any | None]: ...
    async def delete_device_sender_key(
        self, target: Any, group_id: str | None = None
    ) -> int: ...
    async def mark_forget_sender_key(
        self, group_id: str, participants: Sequence[Any]
    ) -> int: ...
    async def clear(self) -> None: ...
