"""In-memory message-secret backend (mirrors ``message-secret.store.ts``).

There is deliberately no background expiry sweep: ``asyncio``-only core code
never spawns threads, so entries expire lazily on read and via
:meth:`WaMessageSecretMemoryStore.cleanup_expired`.
"""

from __future__ import annotations

import logging
import math
import time
from collections.abc import Sequence
from dataclasses import dataclass

from zapy._store.contracts.message_secret import (
    WaMessageSecretEntry,
    WaMessageSecretEntryWithId,
    WaMessageSecretStore,
)
from zapy._util.coercion import resolve_positive
from zapy._util.collections import set_bounded_map_entry

_DEFAULT_TTL_MS = 30 * 60 * 1000
_DEFAULT_MAX_SECRETS = 10_000


@dataclass(frozen=True, slots=True)
class _CachedEntry:
    secret: bytes
    sender_jid: str
    expires_at_ms: float


class WaMessageSecretMemoryStore(WaMessageSecretStore):
    """In-memory per-message secrets with TTL expiry and a size bound."""

    def __init__(
        self,
        ttl_ms: int | float = _DEFAULT_TTL_MS,
        max_secrets: int | float | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        if (
            isinstance(ttl_ms, bool)
            or not isinstance(ttl_ms, (int, float))
            or not math.isfinite(ttl_ms)
            or ttl_ms <= 0
        ):
            raise ValueError("message-secret ttlMs must be a positive finite number")
        self._secrets: dict[str, _CachedEntry] = {}
        self._ttl_ms = float(ttl_ms)
        self._max_secrets = resolve_positive(
            max_secrets,
            _DEFAULT_MAX_SECRETS,
            "WaMessageSecretMemoryStoreOptions.maxSecrets",
        )
        self._logger = logger
        self._capacity_warned = False

    async def get(
        self, message_id: str, now_ms: float | None = None
    ) -> WaMessageSecretEntry | None:
        now = time.time() * 1000.0 if now_ms is None else now_ms
        cached = self._secrets.get(message_id)
        if cached is None:
            return None
        if cached.expires_at_ms <= now:
            del self._secrets[message_id]
            return None
        return WaMessageSecretEntry(secret=cached.secret, sender_jid=cached.sender_jid)

    async def get_batch(
        self, message_ids: Sequence[str], now_ms: float | None = None
    ) -> list[WaMessageSecretEntry | None]:
        now = time.time() * 1000.0 if now_ms is None else now_ms
        result: list[WaMessageSecretEntry | None] = [None] * len(message_ids)
        for index, message_id in enumerate(message_ids):
            cached = self._secrets.get(message_id)
            if cached is None:
                result[index] = None
                continue
            if cached.expires_at_ms <= now:
                del self._secrets[message_id]
                result[index] = None
                continue
            result[index] = WaMessageSecretEntry(
                secret=cached.secret, sender_jid=cached.sender_jid
            )
        return result

    async def set(self, message_id: str, entry: WaMessageSecretEntry) -> None:
        set_bounded_map_entry(
            self._secrets,
            message_id,
            _CachedEntry(
                secret=entry.secret,
                sender_jid=entry.sender_jid,
                expires_at_ms=time.time() * 1000.0 + self._ttl_ms,
            ),
            self._max_secrets,
            self._on_evict,
        )

    async def set_batch(self, entries: Sequence[WaMessageSecretEntryWithId]) -> None:
        now_ms = time.time() * 1000.0
        for item in entries:
            set_bounded_map_entry(
                self._secrets,
                item.message_id,
                _CachedEntry(
                    secret=item.entry.secret,
                    sender_jid=item.entry.sender_jid,
                    expires_at_ms=now_ms + self._ttl_ms,
                ),
                self._max_secrets,
                self._on_evict,
            )

    async def cleanup_expired(self, now_ms: float) -> int:
        removed = 0
        for message_id, entry in list(self._secrets.items()):
            if entry.expires_at_ms > now_ms:
                continue
            del self._secrets[message_id]
            removed += 1
        return removed

    async def clear(self) -> None:
        self._secrets.clear()

    async def destroy(self) -> None:
        self._secrets.clear()

    def _on_evict(self, _key: str, _value: _CachedEntry) -> None:
        self._warn_capacity()

    def _warn_capacity(self) -> None:
        if self._capacity_warned or self._logger is None:
            return
        self._capacity_warned = True
        self._logger.warning(
            "message secret store at capacity, evicting oldest (max=%d)",
            self._max_secrets,
        )
