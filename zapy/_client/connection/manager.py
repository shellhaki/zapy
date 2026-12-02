"""Connection lifecycle manager (mirrors ``WaConnectionManager``).

Owns the websocket/noise comms lifetime: connect, post-pairing restart, and
disconnect. Transport objects are injected as structural protocols so the
manager stays decoupled from the concrete ``WaComms`` port.

DEVIATION: the TS chains lifecycle work through a promise queue
(``lifecycleQueue.then(operation, operation)``); here an ``asyncio.Lock``
serializes the same operations with the same observable ordering. The
post-pairing restart window reads ``WA_DEFAULTS.PAIRING_RESTART_WAIT_MS``
(15s); the constructor accepts an override purely as a test hook.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, Protocol

from zapy._infra.log import Logger
from zapy._util.primitives import to_error

# Verbatim ``src/protocol/defaults.ts`` (lands with the protocol layer).
PAIRING_RESTART_WAIT_MS: float = 15_000

FrameHandler = Callable[[bytes], Awaitable[None]]


def _consume_task_outcome(task: asyncio.Task[object]) -> None:
    """Swallow a background task outcome (its own body already logged)."""
    if not task.cancelled():
        task.exception()


class CommsState(Protocol):
    """Connectivity snapshot reported by the comms object."""

    connected: bool


class WaCommsLike(Protocol):
    """Structural surface of ``WaComms`` used by the manager."""

    def start_comms(self, handler: FrameHandler) -> None: ...
    async def wait_for_connection(self, timeout_ms: float) -> None: ...
    def start_handling_requests(self) -> None: ...
    async def close_socket_and_resume(self) -> None: ...
    async def stop_comms(self) -> None: ...
    def hold_for_server_restart(self, on_closed: Callable[[], None]) -> None: ...
    def get_comms_state(self) -> CommsState: ...
    def get_server_static_key(self) -> bytes | None: ...


class WaCredentialsLike(Protocol):
    """Credentials surface read by the manager."""

    me_jid: str | None
    routing_info: object


class WaAuthClientLike(Protocol):
    """Auth-client surface used by the manager."""

    async def load_or_create_credentials(self) -> WaCredentialsLike: ...
    async def clear_routing_info(self) -> WaCredentialsLike: ...
    def get_current_credentials(self) -> WaCredentialsLike | None: ...
    async def build_comms_config(
        self, options: object, overrides: Mapping[str, object]
    ) -> Mapping[str, Any]: ...
    async def persist_server_static_key(self, key: bytes) -> None: ...
    async def clear_transient_state(self) -> None: ...


class WaKeepAliveLike(Protocol):
    """Keep-alive surface used by the manager."""

    def start(self) -> None: ...
    def stop(self) -> None: ...


class WaNodeOrchestratorLike(Protocol):
    """Orchestrator surface used by the manager."""

    def clear_pending(self, error: Exception) -> None: ...


class WaNodeTransportLike(Protocol):
    """Node-transport surface used by the manager."""

    def bind_comms(self, comms: WaCommsLike | None) -> None: ...


class WaPassiveTasksLike(Protocol):
    """Passive-tasks surface used by the manager."""

    def reset_in_flight_state(self) -> None: ...
    def start_passive_tasks_after_connect(self) -> None: ...


class WaConnectionManager:
    """Serializes connect/disconnect lifecycles and the pairing restart."""

    def __init__(
        self,
        *,
        logger: Logger,
        options: object,
        auth_client: WaAuthClientLike,
        keep_alive: WaKeepAliveLike,
        node_orchestrator: WaNodeOrchestratorLike,
        node_transport: WaNodeTransportLike,
        get_passive_tasks: Callable[[], WaPassiveTasksLike | None],
        clear_stored_credentials: Callable[[], Awaitable[None]],
        on_post_pair_reconnected: Callable[[], None],
        create_comms: Callable[[Mapping[str, Any], Logger], WaCommsLike],
        pairing_restart_wait_ms: float = PAIRING_RESTART_WAIT_MS,
    ) -> None:
        self._logger = logger
        self._options = options
        self._auth_client = auth_client
        self._keep_alive = keep_alive
        self._node_orchestrator = node_orchestrator
        self._node_transport = node_transport
        self._get_passive_tasks = get_passive_tasks
        self._clear_stored_credentials_cb = clear_stored_credentials
        self._on_post_pair_reconnected = on_post_pair_reconnected
        self._create_comms = create_comms
        self._pairing_restart_wait_ms = pairing_restart_wait_ms
        self._comms: WaCommsLike | None = None
        self._clock_skew_ms: float | None = None
        self._media_conn_cache: object = None
        self._connect_task: asyncio.Task[None] | None = None
        self._pairing_reconnect_task: asyncio.Task[None] | None = None
        self._pair_restart_timer: asyncio.TimerHandle | None = None
        self._frame_handler: FrameHandler | None = None
        self._pending_comms: WaCommsLike | None = None
        self._lifecycle_generation = 0
        self._lifecycle_lock = asyncio.Lock()

    async def connect(self, frame_handler: FrameHandler) -> None:
        """Connect; concurrent callers join the in-flight attempt."""
        if self._connect_task is not None:
            self._logger.trace("wa client connect already in-flight")
            await asyncio.shield(self._connect_task)
            return
        self._frame_handler = frame_handler
        generation = self._next_lifecycle_generation()

        async def _run() -> None:
            await self._connect_internal(frame_handler, generation)

        task = asyncio.ensure_future(self._run_lifecycle_operation(_run))
        self._connect_task = task
        try:
            await asyncio.shield(task)
        finally:
            if self._connect_task is task:
                self._connect_task = None

    def await_server_restart_after_pairing(self) -> None:
        """Start the post-pairing restart window; the server ends the socket.

        The unregistered socket stays open until the ``stream:error`` 515
        signal, a server close, or the fallback timer, whichever comes first.
        """
        comms = self._comms
        if comms is None:
            self._logger.trace("pairing restart wait skipped: no active comms")
            return
        self._clear_pair_restart_timer()
        self._logger.debug(
            "wa client waiting for server restart after pairing",
            {"fallbackMs": self._pairing_restart_wait_ms},
        )
        loop = asyncio.get_running_loop()
        self._pair_restart_timer = loop.call_later(
            self._pairing_restart_wait_ms / 1000.0,
            lambda: self._start_pair_restart("fallback_timeout"),
        )
        comms.hold_for_server_restart(lambda: self._start_pair_restart("socket_closed"))

    def handle_server_restart_request(self) -> bool:
        """Claim a ``stream:error`` 515 for the pairing restart window."""
        if self._pair_restart_timer is not None:
            self._start_pair_restart("stream_error_515")
            return True
        return self._pairing_reconnect_task is not None

    async def disconnect(self) -> None:
        """Tear down comms, timers, and transient auth state."""
        self._clear_pair_restart_timer()
        generation = self._next_lifecycle_generation()
        pending = self._pending_comms
        if pending is not None:
            self._pending_comms = None
            self._stop_comms_in_background(
                pending, "failed to stop pending comms during disconnect"
            )
        await self._run_lifecycle_operation(
            lambda: self._disconnect_internal(generation)
        )

    async def clear_stored_credentials(self) -> None:
        """Clear persisted credentials via the injected callback."""
        await self._clear_stored_credentials_cb()

    def is_connected(self) -> bool:
        """Whether live comms report a connected socket."""
        return bool(self._comms is not None and self._comms.get_comms_state().connected)

    def get_comms(self) -> WaCommsLike | None:
        """The active comms object, if any."""
        return self._comms

    def get_clock_skew_ms(self) -> float | None:
        """Last measured server-minus-local clock skew, if any."""
        return self._clock_skew_ms

    def get_media_conn_cache(self) -> object:
        """Cached media-connection endpoints, if any."""
        return self._media_conn_cache

    def set_media_conn_cache(self, value: object) -> None:
        """Replace the cached media-connection endpoints."""
        self._media_conn_cache = value

    def update_clock_skew_from_success(self, server_unix_seconds: float) -> None:
        """Recompute skew from a server timestamp (seconds)."""
        server_ms = server_unix_seconds * 1000.0
        self._clock_skew_ms = server_ms - time.time() * 1000.0
        self._logger.debug(
            "updated clock skew from success",
            {
                "serverUnixSeconds": server_unix_seconds,
                "clockSkewMs": self._clock_skew_ms,
            },
        )

    def set_clock_skew_ms(self, clock_skew_ms: float, source: str) -> None:
        """Record skew unless non-finite; logs only on material changes."""
        import math

        if not math.isfinite(clock_skew_ms):
            return
        previous = self._clock_skew_ms
        self._clock_skew_ms = clock_skew_ms
        if previous is None or abs(previous - clock_skew_ms) >= 1000.0:
            self._logger.debug(
                "clock skew updated",
                {"source": source, "clockSkewMs": clock_skew_ms, "previous": previous},
            )

    async def _connect_internal(
        self, frame_handler: FrameHandler, generation: int
    ) -> None:
        self._assert_lifecycle_current(generation, "connect")
        if self._comms is not None or self._pending_comms is not None:
            self._logger.trace("wa client connect skipped: comms already created")
            return
        self._logger.debug("wa client connect start")
        credentials = await self._auth_client.load_or_create_credentials()
        self._assert_lifecycle_current(generation, "connect")
        try:
            await self._start_comms_with_credentials(
                credentials, frame_handler, generation
            )
        except Exception as error:
            if self._is_lifecycle_superseded_error(error):
                raise
            if credentials.routing_info:
                self._logger.warn(
                    "connect failed with routing info, retrying without routing info",
                    {
                        "message": to_error(error).args[0]
                        if to_error(error).args
                        else ""
                    },
                )
                await self._disconnect_internal(generation)
                self._assert_lifecycle_current(generation, "connect")
                credentials = await self._auth_client.clear_routing_info()
                self._assert_lifecycle_current(generation, "connect")
                await self._start_comms_with_credentials(
                    credentials, frame_handler, generation
                )
            else:
                await self._disconnect_internal(generation)
                raise
        self._assert_lifecycle_current(generation, "connect")
        self._logger.info("wa client connected")

    def _start_pair_restart(self, trigger: str) -> None:
        if self._pair_restart_timer is None:
            return
        self._clear_pair_restart_timer()
        self._logger.debug("wa client restarting after pairing", {"trigger": trigger})
        if self._pairing_reconnect_task is not None:
            self._logger.trace("pairing reconnect already in-flight")
            return
        task = asyncio.ensure_future(
            self._run_lifecycle_operation(
                self._reconnect_as_registered_after_pairing_internal
            )
        )
        self._pairing_reconnect_task = task
        task.add_done_callback(self._on_pairing_reconnect_done)

    def _log_pairing_reconnect_failure(self, task: asyncio.Task[None]) -> None:
        if task.cancelled():
            return
        error = task.exception()
        if error is None:
            return
        if self._is_lifecycle_superseded_error(error):
            self._logger.trace("pairing reconnect canceled by newer lifecycle")
            return
        current = self._auth_client.get_current_credentials()
        self._logger.warn(
            "failed to reconnect after pairing",
            {
                "meJid": current.me_jid if current is not None else None,
                "message": to_error(error).args[0] if to_error(error).args else "",
            },
        )

    def _clear_pair_restart_timer(self) -> None:
        if self._pair_restart_timer is None:
            return
        self._pair_restart_timer.cancel()
        self._pair_restart_timer = None

    def _on_pairing_reconnect_done(self, task: asyncio.Task[None]) -> None:
        if self._pairing_reconnect_task is task:
            self._pairing_reconnect_task = None
        self._log_pairing_reconnect_failure(task)

    async def _reconnect_as_registered_after_pairing_internal(self) -> None:
        frame_handler = self._frame_handler
        if frame_handler is None:
            raise ValueError("pairing reconnect requires an active frame handler")
        credentials = self._auth_client.get_current_credentials()
        if credentials is None or not credentials.me_jid:
            self._logger.trace("pairing reconnect skipped: still unregistered")
            return
        current_comms = self._comms
        if current_comms is None:
            self._logger.trace("pairing reconnect skipped: no active comms")
            return
        generation = self._next_lifecycle_generation()
        self._assert_lifecycle_current(generation, "pairing reconnect")
        self._logger.info("pairing completed, restarting comms as registered")
        self._keep_alive.stop()
        self._node_orchestrator.clear_pending(
            ValueError("restarting comms after pairing")
        )
        self._clear_comms_binding(current_comms)
        await self._stop_comms_quietly(
            current_comms, "failed to stop pre-registration comms"
        )
        self._assert_lifecycle_current(generation, "pairing reconnect")
        await self._start_comms_with_credentials(credentials, frame_handler, generation)
        self._assert_lifecycle_current(generation, "pairing reconnect")
        self._on_post_pair_reconnected()

    async def _disconnect_internal(self, generation: int) -> None:
        if not self._is_lifecycle_current(generation):
            return
        self._logger.debug("wa client disconnect start")
        self._clear_pair_restart_timer()
        self._keep_alive.stop()
        self._node_orchestrator.clear_pending(ValueError("client disconnected"))
        self._clock_skew_ms = None
        self._media_conn_cache = None
        self._frame_handler = None
        passive = self._get_passive_tasks()
        if passive is not None:
            passive.reset_in_flight_state()
        current_comms = self._comms
        pending_comms = self._pending_comms
        self._pending_comms = None
        self._clear_comms_binding(None if current_comms is None else current_comms)
        await self._auth_client.clear_transient_state()
        stops: list[Awaitable[None]] = []
        if pending_comms is not None and pending_comms is not current_comms:
            stops.append(
                self._stop_comms_quietly(
                    pending_comms, "failed to stop pending comms during disconnect"
                )
            )
        if current_comms is not None:
            stops.append(
                self._stop_comms_quietly(
                    current_comms, "failed to stop comms during disconnect"
                )
            )
        if stops:
            await asyncio.gather(*stops)
        if self._is_lifecycle_current(generation):
            self._logger.debug("wa client disconnected")

    async def _start_comms_with_credentials(
        self,
        credentials: WaCredentialsLike,
        frame_handler: FrameHandler,
        generation: int,
    ) -> None:
        self._assert_lifecycle_current(generation, "start comms")
        self._logger.debug(
            "starting comms with credentials",
            {"registered": credentials.me_jid is not None},
        )
        options = self._options
        test_hooks = getattr(options, "test_hooks", None)
        noise_root_ca = getattr(test_hooks, "noise_root_ca", None)
        dangerous = getattr(options, "dangerous", None)
        comms_config = await self._auth_client.build_comms_config(
            options,
            {
                "noiseTrustedRootCa": noise_root_ca,
                "disableNoiseCertificateChainVerification": getattr(
                    dangerous, "disable_noise_certificate_chain_verification", None
                ),
            },
        )
        comms = self._create_comms(comms_config, self._logger)
        self._pending_comms = comms
        self._media_conn_cache = None
        comms.start_comms(frame_handler)
        try:
            await comms.wait_for_connection(
                float(comms_config.get("connectTimeoutMs", 10_000))
            )
            self._assert_lifecycle_current(generation, "start comms")
            if self._pending_comms is not comms:
                raise self._create_lifecycle_superseded_error("start comms")
            self._comms = comms
            self._pending_comms = None
            self._node_transport.bind_comms(comms)
            self._logger.debug("comms connected")
            comms.start_handling_requests()
            if credentials.me_jid:
                self._keep_alive.start()
            else:
                self._keep_alive.stop()
            server_static_key = comms.get_server_static_key()
            if not server_static_key:
                self._logger.trace("no server static key available to persist")
            elif not credentials.me_jid:
                self._logger.trace(
                    "skipping server static key persist while unregistered"
                )
            else:
                await self._auth_client.persist_server_static_key(server_static_key)
                self._assert_lifecycle_current(generation, "start comms")
                self._logger.debug("persisted server static key after comms connect")
            passive = self._get_passive_tasks()
            if passive is not None:
                passive.start_passive_tasks_after_connect()
        except Exception as error:
            if self._pending_comms is comms:
                self._pending_comms = None
            self._clear_comms_binding(comms)
            await self._stop_comms_quietly(
                comms, "failed to cleanup comms after connection start failure"
            )
            if self._is_lifecycle_current(generation):
                raise
            raise self._create_lifecycle_superseded_error("start comms") from error

    def _clear_comms_binding(self, expected_comms: WaCommsLike | None) -> None:
        if (
            expected_comms is not None
            and self._comms is not None
            and self._comms is not expected_comms
        ):
            return
        self._comms = None
        self._node_transport.bind_comms(None)

    async def _stop_comms_quietly(
        self, comms: WaCommsLike, warning_message: str
    ) -> None:
        try:
            await comms.stop_comms()
        except Exception as error:
            normalized = to_error(error)
            self._logger.warn(
                warning_message,
                {"message": normalized.args[0] if normalized.args else ""},
            )

    def _stop_comms_in_background(
        self, comms: WaCommsLike, warning_message: str
    ) -> None:
        task = asyncio.ensure_future(self._stop_comms_quietly(comms, warning_message))
        task.add_done_callback(_consume_task_outcome)

    def _next_lifecycle_generation(self) -> int:
        self._lifecycle_generation += 1
        return self._lifecycle_generation

    async def _run_lifecycle_operation(
        self, operation: Callable[[], Awaitable[None]]
    ) -> None:
        async with self._lifecycle_lock:
            await operation()

    def _is_lifecycle_current(self, generation: int) -> bool:
        return self._lifecycle_generation == generation

    def _assert_lifecycle_current(self, generation: int, context: str) -> None:
        if not self._is_lifecycle_current(generation):
            raise self._create_lifecycle_superseded_error(context)

    @staticmethod
    def _create_lifecycle_superseded_error(context: str) -> ValueError:
        return ValueError(f"{context} superseded by newer lifecycle")

    def _is_lifecycle_superseded_error(self, error: object) -> bool:
        normalized = to_error(error)
        message = normalized.args[0] if normalized.args else ""
        return "superseded by newer lifecycle" in str(message)


__all__ = ["PAIRING_RESTART_WAIT_MS", "WaConnectionManager"]
