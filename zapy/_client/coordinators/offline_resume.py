"""Offline-resume coordinator (mirrors ``WaOfflineResumeCoordinator``).

Drives the offline-queue drain after connect: the server previews a stanza
count, the client requests 200-stanza windows, and the resume ends on the
terminal ``offline`` bulletin or on the stanza timeout — never on the preview
counter, which is a progress estimate rather than an authoritative total.

DEVIATION: the TS uses ``setTimeout``; here timers go through the running
asyncio loop. ``stanza_timeout_s`` / ``batch_debounce_s`` default to the
verbatim ``WA_OFFLINE_RESUME`` values and exist only as a test hook.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Protocol

from zapy._infra.log import Logger
from zapy._transport.node.builders.offline import build_offline_batch_node
from zapy._transport.types import BinaryNode
from zapy._util.primitives import to_error

# Verbatim ``WaOfflineResumeCoordinator`` constants.
OFFLINE_BATCH_SIZE: int = 200
REQUEST_DEBOUNCE_S: float = 0.1
MAX_BATCH_RETRIES: int = 3
STANZA_TIMEOUT_S: float = 60.0

# Verbatim resume states.
OFFLINE_RESUME_INIT: str = "init"
OFFLINE_RESUME_RESUMING: str = "resuming"
OFFLINE_RESUME_COMPLETE: str = "complete"


@dataclass(frozen=True, slots=True)
class WaOfflineResumeEvent:
    """Resume progress event: status plus stanza counters."""

    status: str = OFFLINE_RESUME_INIT
    total_stanzas: int = 0
    remaining_stanzas: int = 0
    forced: bool = False


class WaOfflineResumeRuntime(Protocol):
    """Node-send plus event-emit surface used by offline resume."""

    async def send_node(self, node: BinaryNode) -> None: ...
    def emit_offline_resume(self, event: WaOfflineResumeEvent) -> None: ...


class WaOfflineResumeCoordinator:
    """Requests offline batches until the server ends the resume."""

    def __init__(
        self,
        *,
        logger: Logger,
        runtime: WaOfflineResumeRuntime,
        stanza_timeout_s: float = STANZA_TIMEOUT_S,
        batch_debounce_s: float = REQUEST_DEBOUNCE_S,
    ) -> None:
        self._logger = logger
        self._runtime = runtime
        self._stanza_timeout_s = stanza_timeout_s
        self._batch_debounce_s = batch_debounce_s
        self._state = OFFLINE_RESUME_INIT
        self._total_stanzas = 0
        self._pending_stanzas = 0
        self._batch_in_flight = False
        self._batch_retries = 0
        self._resume_generation = 0
        self._last_batch_request_s = 0.0
        self._batch_timer: asyncio.TimerHandle | None = None
        self._stanza_timer: asyncio.TimerHandle | None = None

    @property
    def is_complete(self) -> bool:
        """Whether the resume reached its terminal state."""
        return self._state == OFFLINE_RESUME_COMPLETE

    @property
    def is_resuming(self) -> bool:
        """Whether a resume is currently draining."""
        return self._state == OFFLINE_RESUME_RESUMING

    def handle_offline_preview(self, stanza_count: int) -> None:
        """Start a resume from the server's preview count."""
        self._clear_timers()
        self._state = OFFLINE_RESUME_RESUMING
        self._total_stanzas = stanza_count
        self._pending_stanzas = stanza_count
        self._batch_in_flight = False
        self._batch_retries = 0
        self._resume_generation += 1
        self._last_batch_request_s = 0.0
        self._logger.info("offline resume started", {"totalStanzas": stanza_count})
        self._runtime.emit_offline_resume(
            WaOfflineResumeEvent(
                status="resuming",
                total_stanzas=stanza_count,
                remaining_stanzas=stanza_count,
                forced=False,
            )
        )
        self._request_offline_batch()
        self._reset_stanza_timeout()

    def handle_offline_complete(self, server_stanza_count: int) -> None:
        """End the resume on the server's terminal ``offline`` bulletin."""
        if self._state != OFFLINE_RESUME_RESUMING:
            return
        self._complete_resume(False, server_stanza_count)

    def track_offline_stanza(self) -> None:
        """Count one delivered stanza and schedule the next window."""
        if self._state != OFFLINE_RESUME_RESUMING:
            return
        self._pending_stanzas = max(0, self._pending_stanzas - 1)
        self._batch_in_flight = False
        self._reset_stanza_timeout()
        self._schedule_next_batch()

    def reset(self) -> None:
        """Drop resume state and cancel all resume timers."""
        self._clear_timers()
        self._state = OFFLINE_RESUME_INIT
        self._total_stanzas = 0
        self._pending_stanzas = 0
        self._batch_in_flight = False
        self._batch_retries = 0
        self._resume_generation += 1
        self._last_batch_request_s = 0.0

    def _complete_resume(
        self, forced: bool, server_stanza_count: int | None = None
    ) -> None:
        self._clear_timers()
        self._state = OFFLINE_RESUME_COMPLETE
        self._batch_in_flight = False
        self._logger.info(
            "offline resume complete",
            {
                "totalStanzas": self._total_stanzas,
                "remainingStanzas": self._pending_stanzas,
                "serverStanzaCount": server_stanza_count,
                "forced": forced,
            },
        )
        self._runtime.emit_offline_resume(
            WaOfflineResumeEvent(
                status="complete",
                total_stanzas=self._total_stanzas,
                remaining_stanzas=self._pending_stanzas,
                forced=forced,
            )
        )

    def _schedule_next_batch(self) -> None:
        if self._batch_in_flight or self._batch_timer is not None:
            return
        elapsed = time.monotonic() - self._last_batch_request_s
        if elapsed >= self._batch_debounce_s:
            self._request_offline_batch()
            return
        loop = asyncio.get_running_loop()
        self._batch_timer = loop.call_later(
            self._batch_debounce_s - elapsed, self._on_batch_timer
        )

    def _on_batch_timer(self) -> None:
        self._batch_timer = None
        if self._state == OFFLINE_RESUME_RESUMING:
            self._schedule_next_batch()

    def _request_offline_batch(self) -> None:
        self._batch_in_flight = True
        self._last_batch_request_s = time.monotonic()
        self._logger.debug(
            "offline batch requested",
            {
                "batchSize": OFFLINE_BATCH_SIZE,
                "remainingStanzas": self._pending_stanzas,
            },
        )
        task = asyncio.ensure_future(self._send_offline_batch(self._resume_generation))
        task.add_done_callback(_swallow_outcome)

    async def _send_offline_batch(self, generation: int) -> None:
        try:
            await self._runtime.send_node(build_offline_batch_node(OFFLINE_BATCH_SIZE))
            if generation == self._resume_generation:
                self._batch_retries = 0
        except Exception as error:
            if (
                generation != self._resume_generation
                or self._state != OFFLINE_RESUME_RESUMING
            ):
                return
            self._batch_in_flight = False
            self._batch_retries += 1
            if self._batch_retries > MAX_BATCH_RETRIES:
                normalized = to_error(error)
                self._logger.warn(
                    "offline batch request failed, giving up",
                    {
                        "attempts": self._batch_retries,
                        "remainingStanzas": self._pending_stanzas,
                        "message": normalized.args[0] if normalized.args else "",
                    },
                )
                return
            normalized = to_error(error)
            self._logger.debug(
                "offline batch request failed, retrying",
                {
                    "attempt": self._batch_retries,
                    "message": normalized.args[0] if normalized.args else "",
                },
            )
            self._schedule_next_batch()

    def _reset_stanza_timeout(self) -> None:
        if self._stanza_timer is not None:
            self._stanza_timer.cancel()
        loop = asyncio.get_running_loop()
        self._stanza_timer = loop.call_later(
            self._stanza_timeout_s, self._on_stanza_timeout
        )

    def _on_stanza_timeout(self) -> None:
        self._stanza_timer = None
        if self._state == OFFLINE_RESUME_RESUMING:
            self._logger.warn(
                "offline resume forced complete due to stanza timeout",
                {
                    "totalStanzas": self._total_stanzas,
                    "remainingStanzas": self._pending_stanzas,
                },
            )
            self._complete_resume(True)

    def _clear_timers(self) -> None:
        if self._stanza_timer is not None:
            self._stanza_timer.cancel()
            self._stanza_timer = None
        if self._batch_timer is not None:
            self._batch_timer.cancel()
            self._batch_timer = None


def _swallow_outcome(task: asyncio.Task[object]) -> None:
    """Drop a fire-and-forget batch outcome (its body already handled it)."""
    if not task.cancelled():
        task.exception()


__all__ = [
    "MAX_BATCH_RETRIES",
    "OFFLINE_BATCH_SIZE",
    "OFFLINE_RESUME_COMPLETE",
    "OFFLINE_RESUME_INIT",
    "OFFLINE_RESUME_RESUMING",
    "REQUEST_DEBOUNCE_S",
    "STANZA_TIMEOUT_S",
    "WaOfflineResumeCoordinator",
    "WaOfflineResumeEvent",
    "WaOfflineResumeRuntime",
]
