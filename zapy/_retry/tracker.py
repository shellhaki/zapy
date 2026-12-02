"""Outbound retry tracker (mirrors ``src/retry/tracker.ts``)."""

from __future__ import annotations

import inspect
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

from zapy._protocol import jid as _jid
from zapy._retry.codec import encode_retry_replay_payload
from zapy._retry.constants import RETRY_OUTBOUND_TTL_MS
from zapy._retry.types import WaRetryOpaqueNodeReplayPayload, WaRetryReplayPayload
from zapy._store.contracts.retry import WaRetryStore
from zapy._util.primitives import to_error


class TrackerLogger(Protocol):
    """Logger surface the tracker needs."""

    def warn(self, message: str, context: dict[str, Any] | None = ...) -> None: ...


@dataclass(frozen=True, slots=True)
class OutboundRetryTrackHint:
    """Tracking hint for one outbound publish."""

    replay_payload: WaRetryReplayPayload
    message_id_hint: str | None = None
    to_jid: str | None = None
    eligible_requester_device_jids: tuple[str, ...] | None = None


class OutboundRetryTracker(Protocol):
    """Runs `publish`, then persists a retry-outbound record."""

    async def track(
        self,
        hint: OutboundRetryTrackHint,
        publish: Callable[[], Awaitable[Any]],
    ) -> Any: ...


def _normalize_eligible_requester_device_jids(
    values: tuple[str, ...] | list[str] | None,
) -> list[str] | None:
    if not values:
        return None
    deduped: list[str] = []
    seen: set[str] = set()
    for raw in values:
        candidate = raw.strip()
        if not candidate or candidate in seen:
            continue
        try:
            normalized = _jid.to_user_jid(candidate)
        except ValueError:
            continue
        seen.add(candidate)
        deduped.append(normalized)
    return deduped or None


def create_outbound_retry_tracker(
    *,
    retry_store: WaRetryStore,
    logger: TrackerLogger,
) -> OutboundRetryTracker:
    """Build a tracker backed by ``retry_store``."""

    async def _get_ttl_ms() -> int:
        try:
            raw_ttl: Any = retry_store.get_ttl_ms()
            if inspect.isawaitable(raw_ttl):
                raw_ttl = await raw_ttl
        except Exception:
            raw_ttl = None
        return raw_ttl if isinstance(raw_ttl, int) else RETRY_OUTBOUND_TTL_MS

    async def _supports_raw() -> bool:
        try:
            raw_value: Any = retry_store.supports_raw_replay_payload()
            if inspect.isawaitable(raw_value):
                raw_value = await raw_value
            return bool(raw_value)
        except Exception:
            return False

    async def _safe_upsert(record: dict[str, Any]) -> bool:
        try:
            await retry_store.upsert_outbound_message(record)
        except Exception as error:
            logger.warn(
                "failed to persist retry outbound message record",
                {
                    "messageId": record.get("messageId"),
                    "to": record.get("toJid"),
                    "mode": record.get("replayMode"),
                    "message": str(to_error(error)),
                },
            )
            return False
        return True

    class _Tracker:
        async def track(
            self,
            hint: OutboundRetryTrackHint,
            publish: Callable[[], Awaitable[Any]],
        ) -> Any:
            payload = hint.replay_payload
            replay_mode = payload.mode
            if isinstance(payload, WaRetryOpaqueNodeReplayPayload):
                resolved_to_jid = hint.to_jid or ""
            else:
                resolved_to_jid = hint.to_jid or str(payload.to)
            stored_payload: bytes | WaRetryReplayPayload
            if await _supports_raw():
                stored_payload = payload
            else:
                stored_payload = encode_retry_replay_payload(payload)
            eligible = _normalize_eligible_requester_device_jids(
                hint.eligible_requester_device_jids
            )
            if (
                not eligible
                and resolved_to_jid
                and not _jid.is_group_or_broadcast_jid(resolved_to_jid)
            ):
                try:
                    eligible = [_jid.to_user_jid(resolved_to_jid)]
                except ValueError:
                    eligible = None

            result = await publish()
            message_id = str(getattr(result, "id", "") or "").strip()
            if not message_id:
                logger.warn(
                    "retry outbound record skipped: publish returned empty message id",
                    {"to": resolved_to_jid, "mode": replay_mode},
                )
                return result
            now_ms = int(time.time() * 1000)
            ttl_ms = await _get_ttl_ms()
            await _safe_upsert(
                {
                    "messageId": message_id,
                    "toJid": resolved_to_jid,
                    "eligibleRequesterDeviceJids": eligible,
                    "deliveredRequesterDeviceJids": [],
                    "replayMode": replay_mode,
                    "replayPayload": stored_payload,
                    "state": "pending",
                    "updatedAtMs": now_ms,
                    "expiresAtMs": now_ms + ttl_ms,
                }
            )
            return result

    return _Tracker()
