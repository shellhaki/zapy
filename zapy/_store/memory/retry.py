"""In-memory retry store (mirrors ``src/store/memory/retry.store.ts``)."""

from __future__ import annotations

import copy
import math
from dataclasses import dataclass
from typing import Any

from zapy._util.coercion import resolve_positive
from zapy._util.collections import set_bounded_map_entry

# DEVIATION: no background expiry timer (the port is synchronous with no
# threads per repo conventions); entries expire lazily via cleanup_expired
# and destroy() only clears the maps.
_DEFAULT_TTL_MS = 60 * 1000
_DEFAULT_MAX_OUTBOUND_MESSAGES = 10_000
_DEFAULT_MAX_INBOUND_COUNTERS = 20_000


@dataclass
class WaRetryMemoryStoreOptions:
    """Options for :class:`WaRetryMemoryStore`."""

    max_outbound_messages: int | float | None = None
    max_inbound_counters: int | float | None = None
    logger: Any = None


@dataclass
class _RetryInboundCounterRecord:
    count: int
    expires_at_ms: int | float


class WaRetryMemoryStore:
    """In-memory outbound retry messages plus inbound retry counters."""

    def __init__(
        self,
        ttl_ms: int | float = _DEFAULT_TTL_MS,
        options: WaRetryMemoryStoreOptions | None = None,
    ) -> None:
        if (
            isinstance(ttl_ms, bool)
            or not isinstance(ttl_ms, (int, float))
            or not math.isfinite(ttl_ms)
            or ttl_ms <= 0
        ):
            raise ValueError("retry ttlMs must be a positive finite number")
        resolved = options if options is not None else WaRetryMemoryStoreOptions()
        self._outbound_messages: dict[str, Any] = {}
        self._eligible_sets: dict[str, set[str]] = {}
        self._inbound_counters: dict[str, _RetryInboundCounterRecord] = {}
        self._ttl_ms = ttl_ms
        self._max_outbound_messages = resolve_positive(
            resolved.max_outbound_messages,
            _DEFAULT_MAX_OUTBOUND_MESSAGES,
            "WaRetryMemoryStoreOptions.maxOutboundMessages",
        )
        self._max_inbound_counters = resolve_positive(
            resolved.max_inbound_counters,
            _DEFAULT_MAX_INBOUND_COUNTERS,
            "WaRetryMemoryStoreOptions.maxInboundCounters",
        )
        self._logger = resolved.logger
        self._outbound_capacity_warned = False
        self._inbound_capacity_warned = False

    def _warn_outbound_capacity(self) -> None:
        if self._outbound_capacity_warned or self._logger is None:
            return
        self._outbound_capacity_warned = True
        self._logger.warn(
            "retry outbound store at capacity, evicting oldest",
            {"max": self._max_outbound_messages},
        )

    def _warn_inbound_capacity(self) -> None:
        if self._inbound_capacity_warned or self._logger is None:
            return
        self._inbound_capacity_warned = True
        self._logger.warn(
            "retry inbound counters at capacity, evicting oldest",
            {"max": self._max_inbound_counters},
        )

    def _on_outbound_evict(self, message_id: str, _record: Any) -> None:
        self._eligible_sets.pop(message_id, None)
        self._warn_outbound_capacity()

    def _on_inbound_evict(self, _key: str, _record: _RetryInboundCounterRecord) -> None:
        self._warn_inbound_capacity()

    def get_ttl_ms(self) -> int | float:
        """Return the TTL this store was constructed with."""
        return self._ttl_ms

    def supports_raw_replay_payload(self) -> bool:
        """Always true: this store keeps the replay payload as given."""
        return True

    async def get_outbound_requester_status(
        self, message_id: str, requester_device_jid: str
    ) -> dict[str, bool] | None:
        """Eligibility/delivery of ``requester_device_jid`` for ``message_id``."""
        current = self._outbound_messages.get(message_id)
        if current is None:
            return None
        eligible = current.eligible_requester_device_jids
        if not eligible:
            return None
        eligible_set = self._eligible_sets.get(current.message_id)
        if eligible_set is not None:
            is_eligible = requester_device_jid in eligible_set
        else:
            is_eligible = requester_device_jid in eligible
        if not is_eligible:
            return {"eligible": False, "delivered": False}
        delivered = current.delivered_requester_device_jids
        if delivered is not None and requester_device_jid in delivered:
            return {"eligible": True, "delivered": True}
        return {"eligible": True, "delivered": False}

    async def upsert_outbound_message(self, record: Any) -> None:
        """Store a copy of ``record``, evicting the oldest message when full."""
        stored = copy.copy(record)
        eligible = record.eligible_requester_device_jids
        delivered = record.delivered_requester_device_jids
        stored.eligible_requester_device_jids = (
            list(eligible) if eligible is not None else None
        )
        stored.delivered_requester_device_jids = (
            list(delivered) if delivered is not None else None
        )
        set_bounded_map_entry(
            self._outbound_messages,
            record.message_id,
            stored,
            self._max_outbound_messages,
            self._on_outbound_evict,
        )
        if eligible:
            self._eligible_sets[record.message_id] = set(eligible)
        else:
            self._eligible_sets.pop(record.message_id, None)

    async def delete_outbound_message(self, message_id: str) -> int:
        """Remove ``message_id``; return 1 when something was removed, else 0."""
        existed = self._outbound_messages.pop(message_id, None) is not None
        self._eligible_sets.pop(message_id, None)
        return 1 if existed else 0

    async def get_outbound_message(self, message_id: str) -> Any | None:
        """Return the stored record for ``message_id``, or ``None``."""
        return self._outbound_messages.get(message_id)

    async def update_outbound_message_state(
        self,
        message_id: str,
        state: Any,
        updated_at_ms: int | float,
        expires_at_ms: int | float,
    ) -> None:
        """Refresh state and timestamps of ``message_id``; no-op when absent."""
        current = self._outbound_messages.get(message_id)
        if current is None:
            return
        stored = copy.copy(current)
        stored.state = state
        stored.updated_at_ms = updated_at_ms
        stored.expires_at_ms = expires_at_ms
        set_bounded_map_entry(
            self._outbound_messages,
            message_id,
            stored,
            self._max_outbound_messages,
            self._on_outbound_evict,
        )

    async def mark_outbound_requester_delivered(
        self,
        message_id: str,
        requester_device_jid: str,
        updated_at_ms: int | float,
        expires_at_ms: int | float,
    ) -> None:
        """Record a delivery receipt; no-op when ``message_id`` is absent."""
        current = self._outbound_messages.get(message_id)
        if current is None:
            return
        delivered = set(current.delivered_requester_device_jids or [])
        delivered.add(requester_device_jid)
        stored = copy.copy(current)
        stored.delivered_requester_device_jids = list(delivered)
        stored.updated_at_ms = updated_at_ms
        stored.expires_at_ms = expires_at_ms
        set_bounded_map_entry(
            self._outbound_messages,
            message_id,
            stored,
            self._max_outbound_messages,
            self._on_outbound_evict,
        )

    async def increment_inbound_counter(
        self,
        message_id: str,
        requester_jid: str,
        _updated_at_ms: int | float,
        expires_at_ms: int | float,
    ) -> int:
        """Bump the retry counter for a ``messageId|requesterJid`` pair."""
        key = f"{message_id}|{requester_jid}"
        current = self._inbound_counters.get(key)
        count = current.count + 1 if current is not None else 1
        set_bounded_map_entry(
            self._inbound_counters,
            key,
            _RetryInboundCounterRecord(count=count, expires_at_ms=expires_at_ms),
            self._max_inbound_counters,
            self._on_inbound_evict,
        )
        return count

    async def cleanup_expired(self, now_ms: int | float) -> int:
        """Drop outbound messages and counters with ``expiresAtMs <= nowMs``."""
        removed = 0
        for message_id, record in list(self._outbound_messages.items()):
            if record.expires_at_ms > now_ms:
                continue
            del self._outbound_messages[message_id]
            self._eligible_sets.pop(message_id, None)
            removed += 1
        for key, record in list(self._inbound_counters.items()):
            if record.expires_at_ms > now_ms:
                continue
            del self._inbound_counters[key]
            removed += 1
        return removed

    async def clear(self) -> None:
        """Drop every outbound message and inbound counter."""
        self._outbound_messages.clear()
        self._eligible_sets.clear()
        self._inbound_counters.clear()

    async def destroy(self) -> None:
        """Clear all state (no background timer exists in this port)."""
        await self.clear()
