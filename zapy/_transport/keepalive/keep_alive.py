"""Periodic ping keepalive with dead-socket detection (mirrors ``WaKeepAlive``).

Pings the server on an interval with jitter, skips while another ping is in
flight or recent inbound traffic proves liveness, and resumes the socket
when a ping fails. Server ``t`` timestamps feed clock-skew measurement.
"""

from __future__ import annotations

import asyncio
import math
import random
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from zapy._infra.log import Logger
from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._transport.types import BinaryNode
from zapy._util.primitives import normalize_non_negative_integer, to_error

_KEEPALIVE_DEFAULT_JITTER_RATIO = 0.1
_KEEPALIVE_DEFAULT_MIN_JITTER_MS = 250
_KEEPALIVE_MAX_JITTER_RATIO = 0.5


def _now_ms() -> float:
    return time.time() * 1000


@dataclass
class WaKeepAliveOptions:
    """Construction options for :class:`WaKeepAlive`."""

    logger: Logger
    node_orchestrator: Any
    get_comms: Callable[[], Any | None]
    interval_ms: float | None = None
    get_interval_ms: Callable[[], float] | None = None
    timeout_ms: float | None = None
    host_domain: str | None = None
    jitter_ratio: float | None = None
    min_jitter_ms: float | None = None
    on_clock_skew_ms: Callable[[float], None] | None = None


class WaKeepAlive:
    """Owns the ping loop; ``start()`` begins it, ``stop()`` ends it."""

    def __init__(self, options: WaKeepAliveOptions) -> None:
        self._logger = options.logger
        self._orchestrator = options.node_orchestrator
        self._get_comms = options.get_comms
        self._base_interval_ms = (
            options.interval_ms
            if options.interval_ms is not None
            else _defaults.HEALTH_CHECK_INTERVAL_MS
        )
        self._get_interval_ms = options.get_interval_ms
        self._timeout_ms = (
            options.timeout_ms
            if options.timeout_ms is not None
            else _defaults.DEAD_SOCKET_TIMEOUT_MS
        )
        if options.host_domain is not None:
            self._host_domain = options.host_domain
        else:
            self._host_domain = _defaults.HOST_DOMAIN
        self._jitter_ratio = self._normalize_jitter_ratio(options.jitter_ratio)
        self._min_jitter_ms = normalize_non_negative_integer(
            options.min_jitter_ms, _KEEPALIVE_DEFAULT_MIN_JITTER_MS
        )
        self._on_clock_skew_ms = options.on_clock_skew_ms
        self._timer: asyncio.TimerHandle | None = None
        self._generation = 0
        self._in_flight = False

    def start(self) -> None:
        """Begin pinging (resets any previous run)."""
        self._logger.info(
            "keepalive start",
            {
                "intervalMs": self._resolve_interval_ms(),
                "timeoutMs": self._timeout_ms,
                "jitterRatio": self._jitter_ratio,
                "minJitterMs": self._min_jitter_ms,
            },
        )
        self._generation += 1
        self._in_flight = False
        self._clear_timer()
        self._schedule(self._generation)

    def stop(self) -> None:
        """Stop pinging; an in-flight ping will not trigger a resume."""
        self._logger.info("keepalive stop")
        self._generation += 1
        self._in_flight = False
        self._clear_timer()

    def _schedule(self, generation: int) -> None:
        if generation != self._generation:
            return
        self._clear_timer()
        delay_ms = self._compute_next_delay_ms()
        loop = asyncio.get_running_loop()
        self._timer = loop.call_later(delay_ms / 1000, self._fire, generation)
        self._logger.trace(
            "keepalive scheduled",
            {
                "generation": generation,
                "inMs": delay_ms,
                "baseIntervalMs": self._resolve_interval_ms(),
            },
        )

    def _fire(self, generation: int) -> None:
        self._timer = None
        asyncio.ensure_future(self._run(generation))

    async def _run(self, generation: int) -> None:
        if generation != self._generation:
            return
        comms = self._get_comms()
        if comms is None or not comms.get_comms_state().connected:
            self._logger.trace("keepalive skipped: comms not connected")
            self._schedule(generation)
            return
        if self._in_flight:
            self._logger.trace("keepalive skipped: ping already in flight")
            self._schedule(generation)
            return
        if self._orchestrator.has_pending():
            inbound_idle_ms = _now_ms() - comms.get_last_inbound_at_ms()
            if inbound_idle_ms < self._timeout_ms:
                self._logger.trace(
                    "keepalive skipped: pending queries with recent inbound",
                    {"inboundIdleMs": inbound_idle_ms},
                )
                self._schedule(generation)
                return
            self._logger.debug(
                "keepalive pinging despite pending queries: inbound is silent",
                {"inboundIdleMs": inbound_idle_ms, "timeoutMs": self._timeout_ms},
            )
        self._in_flight = True
        started_at = _now_ms()
        try:
            response = await self._orchestrator.query(
                BinaryNode(
                    tag=WA_NODE_TAGS["IQ"],
                    attrs={
                        "to": self._host_domain,
                        "type": WA_IQ_TYPES["GET"],
                        "xmlns": WA_XMLNS["WHATSAPP_PING"],
                    },
                ),
                self._timeout_ms,
            )
            received_at = _now_ms()
            self._logger.debug(
                "keepalive ping success", {"latencyMs": received_at - started_at}
            )
            if self._on_clock_skew_ms is not None:
                server_t = self._parse_server_time(response)
                if server_t is not None:
                    half_rtt_ms = round((received_at - started_at) / 2)
                    self._on_clock_skew_ms(server_t * 1000 - (started_at + half_rtt_ms))
        except Exception as error:
            if generation != self._generation:
                self._logger.trace(
                    "keepalive stopped during in-flight ping, not resuming"
                )
                return
            self._logger.warn(
                "keepalive ping failed, reconnecting socket",
                {"message": str(to_error(error))},
            )
            self._orchestrator.clear_pending(
                Exception("socket resume requested by keepalive ping failure")
            )
            try:
                result = comms.close_socket_and_resume()
                if asyncio.isfuture(result) or asyncio.iscoroutine(result):
                    await result
            except Exception as resume_error:
                self._logger.warn(
                    "keepalive reconnect failed",
                    {"message": str(to_error(resume_error))},
                )
        finally:
            self._in_flight = False
        self._schedule(generation)

    @staticmethod
    def _parse_server_time(response: BinaryNode) -> float | None:
        raw = response.attrs.get("t")
        if raw is None:
            return None
        try:
            server_t = float(raw)
        except ValueError:
            return None
        if not math.isfinite(server_t) or server_t <= 0:
            return None
        return server_t

    @staticmethod
    def _normalize_jitter_ratio(value: float | None) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return _KEEPALIVE_DEFAULT_JITTER_RATIO
        if not math.isfinite(value):
            return _KEEPALIVE_DEFAULT_JITTER_RATIO
        return min(max(float(value), 0.0), _KEEPALIVE_MAX_JITTER_RATIO)

    def _resolve_interval_ms(self) -> float:
        if self._get_interval_ms is None:
            candidate = self._base_interval_ms
        else:
            candidate = self._get_interval_ms()
        if (
            isinstance(candidate, bool)
            or not isinstance(candidate, (int, float))
            or not math.isfinite(candidate)
            or candidate <= 0
        ):
            return self._base_interval_ms
        return candidate

    def _compute_next_delay_ms(self) -> float:
        interval_ms = self._resolve_interval_ms()
        if interval_ms <= 0:
            return 0
        if self._jitter_ratio <= 0 and self._min_jitter_ms <= 0:
            return interval_ms
        ratio_jitter_ms = math.floor(interval_ms * self._jitter_ratio)
        jitter_window_ms = max(self._min_jitter_ms, ratio_jitter_ms)
        if jitter_window_ms <= 0:
            return interval_ms
        offset_ms = math.floor(random.random() * (jitter_window_ms * 2 + 1))
        offset_ms -= jitter_window_ms
        return max(1, interval_ms + offset_ms)

    def _clear_timer(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None


__all__ = ["WaKeepAlive", "WaKeepAliveOptions"]
