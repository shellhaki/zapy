"""Port of ``src/transport/keepalive/__tests__/keepalive.test.ts``.

Fake timers become real 5ms intervals; clock control comes from monkeypatching
the module clock.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from zapy._infra.log import create_noop_logger
from zapy._transport.keepalive import keep_alive as keep_alive_module
from zapy._transport.keepalive.keep_alive import WaKeepAlive, WaKeepAliveOptions
from zapy._transport.types import BinaryNode


class _Orchestrator:
    def __init__(
        self,
        query: Callable[[BinaryNode, float], Awaitable[BinaryNode]] | None = None,
        pending: bool = False,
    ) -> None:
        self._query = query
        self._pending = pending
        self.cleared: list[str] = []

    def has_pending(self) -> bool:
        return self._pending

    def clear_pending(self, reason: Exception) -> None:
        self.cleared.append(str(reason))

    async def query(self, node: BinaryNode, timeout_ms: float) -> BinaryNode:
        assert self._query is not None
        result = await self._query(node, timeout_ms)
        assert isinstance(result, BinaryNode)
        return result


class _CommsState:
    def __init__(self, connected: bool) -> None:
        self.connected = connected


class _Comms:
    def __init__(
        self, connected: bool = True, last_inbound_at_ms: float | None = None
    ) -> None:
        self._connected = connected
        self._last_inbound_at_ms = last_inbound_at_ms
        self.resumed = 0

    def get_comms_state(self) -> _CommsState:
        return _CommsState(self._connected)

    def get_last_inbound_at_ms(self) -> float:
        assert self._last_inbound_at_ms is not None
        return self._last_inbound_at_ms

    async def close_socket_and_resume(self) -> None:
        self.resumed += 1


def _options(
    orchestrator: _Orchestrator, comms: _Comms, **overrides: Any
) -> WaKeepAliveOptions:
    kwargs: dict[str, Any] = {
        "logger": create_noop_logger(),
        "node_orchestrator": orchestrator,
        "get_comms": lambda: comms,
        "interval_ms": 5,
        "timeout_ms": 5,
        "jitter_ratio": 0,
        "min_jitter_ms": 0,
    }
    kwargs.update(overrides)
    return WaKeepAliveOptions(**kwargs)


async def test_keepalive_issues_ping_queries_when_connected_and_idle() -> None:
    query_count = 0

    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        nonlocal query_count
        query_count += 1
        return BinaryNode(tag="iq", attrs={"type": "result"})

    keep_alive = WaKeepAlive(
        _options(_Orchestrator(query=query), _Comms(connected=True))
    )
    keep_alive.start()
    await asyncio.sleep(0.05)
    keep_alive.stop()
    assert query_count >= 1


async def test_keepalive_asks_comms_to_resume_when_ping_fails() -> None:
    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        raise TimeoutError("timeout")

    comms = _Comms(connected=True)
    keep_alive = WaKeepAlive(_options(_Orchestrator(query=query), comms))
    keep_alive.start()
    await asyncio.sleep(0.05)
    keep_alive.stop()
    assert comms.resumed >= 1


async def test_keepalive_reports_clock_skew_with_half_rtt_compensation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    skew_updates: list[float] = []
    now_ms = 1_700_000_000_000.0
    latency_ms = 200.0
    server_t_seconds = 1_700_000_001

    def fake_now() -> float:
        return now_ms_holder[0]

    now_ms_holder = [now_ms]

    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        now_ms_holder[0] += latency_ms
        return BinaryNode(
            tag="iq", attrs={"type": "result", "t": str(server_t_seconds)}
        )

    monkeypatch.setattr(keep_alive_module, "_now_ms", fake_now)
    keep_alive = WaKeepAlive(
        _options(
            _Orchestrator(query=query),
            _Comms(connected=True),
            interval_ms=45,
            on_clock_skew_ms=skew_updates.append,
        )
    )
    keep_alive.start()
    deadline = time.monotonic() + 2
    while not skew_updates:
        if time.monotonic() > deadline:
            raise TimeoutError("timed out waiting for the first skew update")
        await asyncio.sleep(0.005)
    keep_alive.stop()

    assert len(skew_updates) == 1
    sent_ms = 1_700_000_000_000.0
    expected = server_t_seconds * 1000 - (sent_ms + latency_ms / 2)
    assert skew_updates[0] == expected


async def test_keepalive_skips_clock_skew_update_without_server_time() -> None:
    skew_updates: list[float] = []

    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        return BinaryNode(tag="iq", attrs={"type": "result"})

    keep_alive = WaKeepAlive(
        _options(
            _Orchestrator(query=query),
            _Comms(connected=True),
            on_clock_skew_ms=skew_updates.append,
        )
    )
    keep_alive.start()
    await asyncio.sleep(0.05)
    keep_alive.stop()
    assert skew_updates == []


async def test_keepalive_ignores_invalid_server_time() -> None:
    skew_updates: list[float] = []

    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        return BinaryNode(tag="iq", attrs={"type": "result", "t": "not-a-number"})

    keep_alive = WaKeepAlive(
        _options(
            _Orchestrator(query=query),
            _Comms(connected=True),
            on_clock_skew_ms=skew_updates.append,
        )
    )
    keep_alive.start()
    await asyncio.sleep(0.05)
    keep_alive.stop()
    assert skew_updates == []


async def test_keepalive_does_not_resume_when_stopped_while_ping_in_flight() -> None:
    loop = asyncio.get_running_loop()
    pending: asyncio.Future[BinaryNode] = loop.create_future()

    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        return await pending

    comms = _Comms(connected=True)
    keep_alive = WaKeepAlive(_options(_Orchestrator(query=query), comms))
    keep_alive.start()
    await asyncio.sleep(0.02)
    keep_alive.stop()
    pending.set_exception(ConnectionError("client disconnected"))
    await asyncio.sleep(0.02)
    assert comms.resumed == 0


async def test_keepalive_pings_despite_pending_queries_when_inbound_is_silent() -> None:
    query_count = 0

    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        nonlocal query_count
        query_count += 1
        return BinaryNode(tag="iq", attrs={"type": "result"})

    comms = _Comms(connected=True, last_inbound_at_ms=0)
    keep_alive = WaKeepAlive(_options(_Orchestrator(query=query, pending=True), comms))
    keep_alive.start()
    await asyncio.sleep(0.05)
    keep_alive.stop()
    assert query_count >= 1


async def test_keepalive_skips_ping_while_pending_queries_have_recent_inbound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    query_count = 0

    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        nonlocal query_count
        query_count += 1
        return BinaryNode(tag="iq", attrs={"type": "result"})

    now_ms = 5_000.0
    monkeypatch.setattr(keep_alive_module, "_now_ms", lambda: now_ms)
    comms = _Comms(connected=True, last_inbound_at_ms=now_ms)
    keep_alive = WaKeepAlive(_options(_Orchestrator(query=query, pending=True), comms))
    keep_alive.start()
    await asyncio.sleep(0.05)
    keep_alive.stop()
    assert query_count == 0


async def test_keepalive_rejects_pending_queries_when_ping_fails() -> None:
    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        raise TimeoutError("timeout")

    orchestrator = _Orchestrator(query=query)
    comms = _Comms(connected=True)
    keep_alive = WaKeepAlive(_options(orchestrator, comms, interval_ms=45))
    keep_alive.start()
    deadline = time.monotonic() + 2
    while not orchestrator.cleared:
        if time.monotonic() > deadline:
            raise TimeoutError("timed out waiting for the first ping failure")
        await asyncio.sleep(0.005)
    keep_alive.stop()
    assert orchestrator.cleared == ["socket resume requested by keepalive ping failure"]
    await asyncio.sleep(0.02)
    assert comms.resumed == 1
