"""In-memory chat-metadata store (mirrors ``src/store/memory/chat-metadata.store.ts``).

Snapshots expire lazily on read plus an explicit ``cleanup_expired`` sweep;
there is no background timer. ``destroy`` only drops cached state.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Any

from zapy._store.contracts.chat_metadata import WaChatMetadataSnapshot
from zapy._util.coercion import resolve_positive
from zapy._util.collections import set_bounded_map_entry

_DEFAULT_TTL_MS = 30 * 60 * 1000
_DEFAULT_MAX_CHATS = 2_048


@dataclass(frozen=True, slots=True)
class WaChatMetadataMemoryStoreRecord(WaChatMetadataSnapshot):
    """Stored snapshot plus the expiry assigned at write time."""

    expires_at_ms: int | float = 0


@dataclass(frozen=True, slots=True)
class WaChatMetadataMemoryStoreOptions:
    """Bounds and logger for :class:`WaChatMetadataMemoryStore`."""

    max_chats: int | None = None
    logger: Any = None


def _now_ms() -> int:
    return int(time.time() * 1000)


class WaChatMetadataMemoryStore:
    """In-memory chat metadata with TTL expiry."""

    def __init__(
        self,
        ttl_ms: int | float = _DEFAULT_TTL_MS,
        options: WaChatMetadataMemoryStoreOptions | None = None,
    ) -> None:
        if (
            isinstance(ttl_ms, bool)
            or not isinstance(ttl_ms, (int, float))
            or not math.isfinite(ttl_ms)
            or ttl_ms <= 0
        ):
            raise ValueError("chatMetadata ttlMs must be a positive finite number")
        resolved = (
            options if options is not None else WaChatMetadataMemoryStoreOptions()
        )
        self._records: dict[str, WaChatMetadataMemoryStoreRecord] = {}
        self._ttl_ms = ttl_ms
        self._max_chats = resolve_positive(
            resolved.max_chats,
            _DEFAULT_MAX_CHATS,
            "WaChatMetadataMemoryStoreOptions.maxChats",
        )
        self._logger = resolved.logger
        self._capacity_warned = False

    def _warn_capacity(self) -> None:
        if self._capacity_warned or self._logger is None:
            return
        self._capacity_warned = True
        self._logger.warn(
            "chat metadata store at capacity, evicting oldest",
            {"max": self._max_chats},
        )

    async def upsert_chat_metadata(self, snapshot: WaChatMetadataSnapshot) -> None:
        set_bounded_map_entry(
            self._records,
            snapshot.chat_jid,
            WaChatMetadataMemoryStoreRecord(
                chat_jid=snapshot.chat_jid,
                updated_at_ms=snapshot.updated_at_ms,
                ephemeral_expiration=snapshot.ephemeral_expiration,
                ephemeral_setting_timestamp=snapshot.ephemeral_setting_timestamp,
                expires_at_ms=snapshot.updated_at_ms + self._ttl_ms,
            ),
            self._max_chats,
            lambda _key, _value: self._warn_capacity(),
        )

    async def get_chat_metadata(
        self, chat_jid: str, now_ms: int | float | None = None
    ) -> WaChatMetadataSnapshot | None:
        record = self._records.get(chat_jid)
        if record is None:
            return None
        now = _now_ms() if now_ms is None else now_ms
        if record.expires_at_ms <= now:
            del self._records[chat_jid]
            return None
        return record

    async def delete_chat_metadata(self, chat_jid: str) -> int:
        if chat_jid in self._records:
            del self._records[chat_jid]
            return 1
        return 0

    async def cleanup_expired(self, now_ms: int | float) -> int:
        removed = 0
        for chat_jid, record in list(self._records.items()):
            if record.expires_at_ms > now_ms:
                continue
            del self._records[chat_jid]
            removed += 1
        return removed

    async def clear(self) -> None:
        self._records.clear()

    async def destroy(self) -> None:
        await self.clear()
