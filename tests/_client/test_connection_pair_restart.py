"""Port of the pairing-restart flows in ``connection.test.ts``.

The post-pairing restart waits for the server's own ``stream:error`` 515
(or close, or the fallback timer) before reconnecting as registered.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from typing import Any

from zapy._client.connection.manager import FrameHandler, WaConnectionManager
from zapy._infra.log import Logger, create_noop_logger
from zapy._transport.comms import WaCommsConfig
from zapy._transport.noise.types import WaNoiseConfig


class FakeCredentials:
    def __init__(self, me_jid: str | None = None, routing_info: object = None) -> None:
        self.me_jid = me_jid
        self.routing_info = routing_info


class FakeComms:
    def __init__(self, connected: bool = False) -> None:
        self.connected = connected
        self.stop_calls = 0
        self.start_calls = 0
        self._restart_cb: Callable[[], None] | None = None

    def start_comms(self, handler: FrameHandler) -> None:
        self.start_calls += 1

    async def wait_for_connection(self, timeout_ms: float) -> None:
        self.connected = True

    def start_handling_requests(self) -> None:
        return None

    async def close_socket_and_resume(self) -> None:
        return None

    async def stop_comms(self) -> None:
        self.stop_calls += 1
        self.connected = False

    def hold_for_server_restart(self, on_closed: Callable[[], None]) -> None:
        self._restart_cb = on_closed

    def get_comms_state(self) -> Any:
        state = _CommsState()
        state.connected = self.connected
        return state

    def get_server_static_key(self) -> bytes | None:
        return None

    def server_close(self) -> None:
        if self._restart_cb is not None:
            self._restart_cb()


class _CommsState:
    def __init__(self) -> None:
        self.connected = False


class FakeAuth:
    def __init__(self, creds: FakeCredentials) -> None:
        self.creds = creds
        self.loads = 0
        self.cleared_routing = 0
        self.persisted_keys: list[bytes] = []

    async def load_or_create_credentials(self) -> Any:
        self.loads += 1
        return self.creds

    async def clear_routing_info(self) -> Any:
        self.cleared_routing += 1
        self.creds.routing_info = None
        return self.creds

    def get_current_credentials(self) -> Any:
        return self.creds

    async def build_comms_config(
        self, options: object, overrides: Mapping[str, object]
    ) -> Any:
        return WaCommsConfig(noise=WaNoiseConfig(), connect_timeout_ms=1_000)

    async def persist_server_static_key(self, key: bytes) -> None:
        self.persisted_keys.append(key)

    async def clear_transient_state(self) -> None:
        return None


class FakeKeepAlive:
    def __init__(self) -> None:
        self.starts = 0
        self.stops = 0

    def start(self) -> None:
        self.starts += 1

    def stop(self) -> None:
        self.stops += 1


class FakeOrchestrator:
    def __init__(self) -> None:
        self.clears = 0

    def clear_pending(self, error: Exception) -> None:
        self.clears += 1


class FakeTransport:
    def __init__(self) -> None:
        self.bound: list[Any] = []

    def bind_comms(self, comms: Any) -> None:
        self.bound.append(comms)


class Harness:
    def __init__(self) -> None:
        self.comms = FakeComms()
        self.auth = FakeAuth(FakeCredentials(me_jid="5511999999999@s.whatsapp.net"))
        self.keep_alive = FakeKeepAlive()
        self.orchestrator = FakeOrchestrator()
        self.transport = FakeTransport()
        self.restarts = 0
        self.post_pair = 0

    def make_manager(
        self,
        seize: bool = True,
        create_comms_override: Any = None,
        clear_override: Any = None,
        **kwargs: Any,
    ) -> WaConnectionManager:
        comms = self.comms

        def _create(config: WaCommsConfig, logger: Logger) -> Any:
            self.restarts += 1
            fresh = FakeComms()
            self.comms = fresh
            return fresh

        async def _frame(frame: bytes) -> None:
            return None

        async def _clear() -> None:
            return None

        manager = WaConnectionManager(
            logger=create_noop_logger(),
            options={},
            auth_client=self.auth,
            keep_alive=self.keep_alive,
            node_orchestrator=self.orchestrator,
            node_transport=self.transport,
            get_passive_tasks=lambda: None,
            clear_stored_credentials=clear_override or _clear,
            on_post_pair_reconnected=self._on_post_pair,
            create_comms=create_comms_override or _create,
            **kwargs,
        )
        if seize:
            manager._comms = comms
            manager._frame_handler = _frame
        return manager

    def _on_post_pair(self) -> None:
        self.post_pair += 1


async def _settle() -> None:
    for _ in range(10):
        await asyncio.sleep(0)


async def test_pairing_waits_for_server_and_does_not_stop_comms() -> None:
    harness = Harness()
    manager = harness.make_manager(pairing_restart_wait_ms=30.0)
    old = harness.comms

    manager.await_server_restart_after_pairing()
    await _settle()

    assert old.stop_calls == 0
    assert harness.restarts == 0
    assert harness.post_pair == 0
    await manager.disconnect()


async def test_stream_error_515_after_pairing_restarts_once() -> None:
    harness = Harness()
    manager = harness.make_manager(pairing_restart_wait_ms=30.0)
    old = harness.comms
    manager.await_server_restart_after_pairing()

    assert manager.handle_server_restart_request() is True
    assert manager.handle_server_restart_request() is True
    old.server_close()
    await asyncio.sleep(0.15)
    await _settle()

    assert old.stop_calls == 1
    assert harness.restarts == 1
    assert harness.post_pair == 1


async def test_server_close_after_pairing_restarts_once() -> None:
    harness = Harness()
    manager = harness.make_manager(pairing_restart_wait_ms=30.0)
    old = harness.comms
    manager.await_server_restart_after_pairing()

    old.server_close()
    old.server_close()
    await asyncio.sleep(0.15)
    await _settle()

    assert old.stop_calls == 1
    assert harness.restarts == 1
    assert harness.post_pair == 1


async def test_fallback_timer_restarts_after_pairing_when_server_silent() -> None:
    harness = Harness()
    manager = harness.make_manager(pairing_restart_wait_ms=50.0)
    old = harness.comms
    manager.await_server_restart_after_pairing()

    await asyncio.sleep(0.01)
    await _settle()
    assert harness.restarts == 0

    await asyncio.sleep(0.15)
    await _settle()
    old.server_close()
    await _settle()

    assert old.stop_calls == 1
    assert harness.restarts == 1
    assert harness.post_pair == 1


async def test_disconnect_while_waiting_cancels_server_restart() -> None:
    harness = Harness()
    manager = harness.make_manager(pairing_restart_wait_ms=30.0)
    old = harness.comms
    manager.await_server_restart_after_pairing()

    await manager.disconnect()
    assert manager.handle_server_restart_request() is False
    old.server_close()
    await asyncio.sleep(0.1)
    await _settle()

    assert harness.restarts == 0
    assert harness.post_pair == 0


def test_stream_error_515_outside_window_goes_to_generic_path() -> None:
    harness = Harness()
    manager = harness.make_manager()

    assert manager.handle_server_restart_request() is False


async def test_connect_retries_without_routing_info_after_failure() -> None:
    harness = Harness()
    harness.comms = FakeComms()
    harness.auth.creds = FakeCredentials(
        me_jid="5511999999999@s.whatsapp.net", routing_info={"token": "abc"}
    )
    attempts = 0

    def _flaky(config: WaCommsConfig, logger: Logger) -> Any:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise ValueError("comms is not connected")
        return FakeComms()

    async def _clear() -> None:
        return None

    async def _frame(frame: bytes) -> None:
        return None

    manager = harness.make_manager(
        seize=False,
        create_comms_override=_flaky,
        clear_override=_clear,
    )
    await manager.connect(_frame)

    assert attempts == 2
    assert harness.auth.cleared_routing == 1
    assert manager.is_connected() is True
    await manager.disconnect()


async def test_connect_marks_registered_and_starts_keepalive() -> None:
    harness = Harness()
    manager = harness.make_manager(seize=False)

    async def _frame(frame: bytes) -> None:
        return None

    await manager.connect(_frame)
    assert manager.is_connected() is True
    assert harness.keep_alive.starts == 1
    await manager.disconnect()
    assert manager.is_connected() is False
    assert manager.get_media_conn_cache() is None


def test_await_server_restart_without_comms_is_noop() -> None:
    harness = Harness()

    async def _clear() -> None:
        return None

    manager = WaConnectionManager(
        logger=create_noop_logger(),
        options={},
        auth_client=harness.auth,
        keep_alive=harness.keep_alive,
        node_orchestrator=harness.orchestrator,
        node_transport=harness.transport,
        get_passive_tasks=lambda: None,
        clear_stored_credentials=_clear,
        on_post_pair_reconnected=lambda: None,
        create_comms=lambda config, logger: FakeComms(),
    )
    manager.await_server_restart_after_pairing()
    assert manager.handle_server_restart_request() is False
