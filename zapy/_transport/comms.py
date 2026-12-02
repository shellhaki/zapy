"""WebSocket + Noise handshake lifecycle (mirrors ``src/transport/WaComms.ts``).

Owns the socket, drives the Noise pairing/login exchange, persists
routing-info/server-static updates, and delivers post-handshake binary
frames to the stanza handler.
"""

from __future__ import annotations

import asyncio
import inspect
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from zapy._infra.log import Logger, get_logger
from zapy._infra.perf import BoundedTaskQueue, BoundedTaskQueueFullError
from zapy._protocol import defaults as _defaults
from zapy._transport.noise.session import WaNoiseSession
from zapy._transport.noise.types import WaNoiseConfig
from zapy._transport.web_socket import (
    SocketCloseInfo,
    SocketOpenInfo,
    WaSocketConfig,
    WaSocketHandlers,
    WaWebSocket,
)
from zapy._util.bytes import bytes_to_base64_urlsafe
from zapy._util.primitives import to_error

_FRAME_HANDLER_QUEUE_MAX_SIZE = 4096
_FRAME_HANDLER_MAX_CONCURRENCY = 8
_PENDING_FRAMES_MAX_COUNT = 2048
_PENDING_FRAMES_MAX_BYTES = 16 * 1024 * 1024


@dataclass
class WaCommsState:
    """Snapshot of the connection state."""

    started: bool = False
    connected: bool = False
    handling_requests: bool = False
    reconnect_attempts: int = 0


@dataclass
class WaCommsConfig:
    """Comms configuration (mirrors ``WaCommsConfig``)."""

    noise: WaNoiseConfig
    url: str | None = None
    urls: list[str] | None = None
    protocols: list[str] | None = None
    headers: dict[str, str] | None = None
    dispatcher: Any | None = None
    agent: Any | None = None
    timeout_interval_ms: float = 10_000
    connect_timeout_ms: float = 10_000
    reconnect_interval_ms: float = 2_000
    max_reconnect_attempts: int | None = None


StanzaHandler = Callable[[bytes], Awaitable[None] | None]
InflateFrame = Callable[[bytes], Awaitable[bytes] | bytes]


@dataclass
class _ConnectionWaiter:
    future: asyncio.Future[None]
    timer: asyncio.TimerHandle


class WaComms:
    """Manages one logical WhatsApp Web connection over Noise+WebSocket."""

    def __init__(self, config: WaCommsConfig, logger: Logger | None = None) -> None:
        if config.noise is None:
            raise ValueError("WaComms requires noise config")
        self._config = self._apply_routing_info_to_socket_config(config)
        self._logger = (
            logger if logger is not None else get_logger("zapy._transport.comms")
        )
        self._socket = WaWebSocket(
            WaSocketConfig(
                url=self._config.url,
                urls=self._config.urls,
                protocols=self._config.protocols,
                dispatcher=self._config.dispatcher,
                agent=self._config.agent,
                headers=self._config.headers,
                timeout_interval_ms=self._config.timeout_interval_ms,
                raw_websocket_constructor=None,
            ),
            self._logger,
        )
        self._socket.set_handlers(
            WaSocketHandlers(
                on_open=self._handle_open_wrapper,
                on_close=self._on_socket_closed,
                on_error=self._on_socket_error,
                on_message=self._on_socket_message,
            )
        )
        self._started = False
        self._connected = False
        self._handling_requests = False
        self._prevent_retry = False
        self._reconnect_attempts = 0
        self._reconnect_timer: asyncio.TimerHandle | None = None
        self._waiters: list[_ConnectionWaiter] = []
        self._stanza_handler: StanzaHandler | None = None
        self._inflate_frame: InflateFrame | None = None
        self._pending_frames: list[bytes] = []
        self._pending_frames_byte_length = 0
        self._pending_frames_overflow_closing = False
        self._resume_in_flight = False
        self._resume_handshake_failures = 0
        self._server_restart_hold: Callable[[], None] | None = None
        self._connection_generation = 0
        self._noise_session: WaNoiseSession | None = None
        self._last_server_static_key: bytes | None = None
        self._last_inbound_at_ms = 0.0
        self._frame_lock = asyncio.Lock()
        self._frame_handler_queue = BoundedTaskQueue(
            _FRAME_HANDLER_QUEUE_MAX_SIZE, _FRAME_HANDLER_MAX_CONCURRENCY
        )

    @staticmethod
    def _apply_routing_info_to_socket_config(config: WaCommsConfig) -> WaCommsConfig:
        routing_info = config.noise.routing_info if config.noise else None
        if not routing_info:
            return config
        ed_value = bytes_to_base64_urlsafe(bytes(routing_info))

        def append_ed(url: str) -> str:
            try:
                parsed = urlparse(url)
                query = dict(parse_qsl(parsed.query, keep_blank_values=True))
                if "ED" not in query:
                    query["ED"] = ed_value
                    parsed = parsed._replace(query=urlencode(query))
                return urlunparse(parsed)
            except ValueError:
                if "ED=" in url:
                    return url
                separator = "&" if "?" in url else "?"
                return f"{url}{separator}ED={ed_value}"

        headers = dict(config.headers) if config.headers else {}
        sticky = headers.get("Cookie", headers.get("cookie", ""))
        headers.pop("cookie", None)
        if "sticky_routing=" not in sticky:
            if sticky:
                headers["Cookie"] = f"{sticky}; sticky_routing="
            else:
                headers["Cookie"] = "sticky_routing="
        if config.urls:
            urls: list[str] | None = [append_ed(entry) for entry in config.urls]
        elif config.url is None:
            urls = [append_ed(entry) for entry in _defaults.CHAT_SOCKET_URLS]
        else:
            urls = None
        return WaCommsConfig(
            noise=config.noise,
            url=append_ed(config.url) if config.url else config.url,
            urls=urls,
            protocols=config.protocols,
            headers=headers,
            dispatcher=config.dispatcher,
            agent=config.agent,
            timeout_interval_ms=config.timeout_interval_ms,
            connect_timeout_ms=config.connect_timeout_ms,
            reconnect_interval_ms=config.reconnect_interval_ms,
            max_reconnect_attempts=config.max_reconnect_attempts,
        )

    def start_comms(
        self, handle_stanza: StanzaHandler, inflate_frame: InflateFrame | None = None
    ) -> None:
        """Begin connecting; frames flow to ``handle_stanza`` once requested."""
        self._logger.debug("comms start requested")
        self._stanza_handler = handle_stanza
        self._inflate_frame = inflate_frame
        self.clear_pending_frames()
        self._pending_frames_overflow_closing = False
        self._started = True
        self._prevent_retry = False
        self._connected = self._socket.is_open()
        self._handling_requests = False
        self._clear_reconnect_timer()
        asyncio.ensure_future(self._open_socket(False))

    async def wait_for_connection(self, timeout_ms: float | None = None) -> None:
        """Wait until the noise session is established (or time out)."""
        wait_ms = (
            timeout_ms if timeout_ms is not None else self._config.connect_timeout_ms
        )
        if not self._started:
            raise ValueError("comms not started")
        if self._connected:
            self._logger.trace("comms waitForConnection immediate success")
            return
        self._logger.debug("comms waiting for connection", {"timeoutMs": wait_ms})
        loop = asyncio.get_running_loop()
        future: asyncio.Future[None] = loop.create_future()

        def on_timeout() -> None:
            self._remove_waiter(future)
            if not future.done():
                future.set_exception(
                    TimeoutError(f"comms connection timeout after {wait_ms}ms")
                )

        timer = loop.call_later(wait_ms / 1000, on_timeout)
        self._waiters.append(_ConnectionWaiter(future=future, timer=timer))
        await future

    def start_handling_requests(self) -> None:
        """Start delivering queued + live frames to the stanza handler."""
        self._handling_requests = True
        self._logger.debug("comms request handling enabled")
        asyncio.ensure_future(self._flush_pending_frames())

    async def stop_comms(self) -> None:
        """Stop everything; pending waiters are rejected."""
        self._logger.debug("comms stop requested")
        self._reset_connection_state(
            started=False,
            connected=False,
            handling_requests=False,
            prevent_retry=True,
            resume_in_flight=False,
            clear_handlers=True,
            reject_waiters_error=ConnectionError("comms stopped"),
        )
        await self._socket.close(1000, "stop_comms")

    def hold_for_server_restart(self, on_closed: Callable[[], None]) -> None:
        """Hand the next close to ``on_closed`` instead of scheduling a reconnect."""
        self._server_restart_hold = on_closed

    async def close_socket_and_resume(self) -> None:
        """Close the socket and reopen it, preserving the request state."""
        if not self._started or self._prevent_retry:
            self._logger.debug("comms resume skipped: comms stopped or retry disabled")
            return
        if self._resume_in_flight:
            self._logger.debug("comms resume skipped: already in flight")
            return
        self._logger.debug("comms close socket and resume requested")
        self._reset_connection_state(
            started=True,
            connected=False,
            handling_requests=self._handling_requests,
            prevent_retry=False,
            resume_in_flight=True,
        )
        await self._socket.close(1000, "resume_socket")
        if not self._resume_in_flight:
            self._logger.debug("comms resume cancelled while closing socket")
            return
        self._resume_in_flight = False
        asyncio.ensure_future(self._open_socket(True))

    async def close_socket_and_prevent_retry(self) -> None:
        """Close the socket and stop reconnecting."""
        self._logger.warn("comms close socket and prevent retry requested")
        self._reset_connection_state(
            started=False,
            connected=False,
            handling_requests=False,
            prevent_retry=True,
            resume_in_flight=False,
            reject_waiters_error=ConnectionError("socket closed and retry disabled"),
        )
        await self._socket.close(1000, "prevent_retry")

    async def send_frame(self, payload: bytes | bytearray) -> None:
        """Encrypt ``payload`` through the Noise session and write it to the socket."""
        session = self._noise_session
        if session is None:
            raise ValueError("noise session not ready")
        wire = await session.encrypt_frame(bytes(payload))
        if session is not self._noise_session:
            raise ValueError("noise session replaced during send")
        await self._socket.send(wire)

    def get_last_inbound_at_ms(self) -> float:
        """Timestamp (ms) of the last raw payload received from the socket."""
        return self._last_inbound_at_ms

    def get_comms_state(self) -> WaCommsState:
        """Snapshot of the connection state."""
        return WaCommsState(
            started=self._started,
            connected=self._connected,
            handling_requests=self._handling_requests,
            reconnect_attempts=self._reconnect_attempts,
        )

    def get_server_static_key(self) -> bytes | None:
        """Latest server static key, cached across reconnects."""
        if self._noise_session is not None:
            current = self._noise_session.get_server_static_key()
            if current is not None:
                self._last_server_static_key = current
                return current
        return self._last_server_static_key

    async def _open_socket(self, is_reconnect: bool) -> None:
        if not self._started or self._prevent_retry:
            self._logger.trace(
                "comms openSocket skipped",
                {"started": self._started, "preventRetry": self._prevent_retry},
            )
            return
        if self._socket.is_open() or self._socket.is_connecting():
            self._logger.trace(
                "comms openSocket skipped: socket already open/connecting"
            )
            return
        if is_reconnect:
            self._reconnect_attempts += 1
            max_attempts = self._config.max_reconnect_attempts
            if max_attempts is not None and self._reconnect_attempts > max_attempts:
                self._prevent_retry = True
                self._started = False
                self._drain_waiters(
                    lambda waiter: waiter.set_exception(
                        ValueError("max reconnect attempts reached")
                    )
                    if not waiter.done()
                    else None
                )
                return
        try:
            self._logger.debug("comms opening websocket", {"isReconnect": is_reconnect})
            await self._socket.open()
        except Exception as error:
            self._connected = False
            if not self._prevent_retry and self._started:
                self._schedule_reconnect()
            self._logger.warn(
                "socket open failed", {"message": str(to_error(error))}
            )

    async def _on_socket_opened(self, _info: SocketOpenInfo) -> None:
        self._logger.debug("comms socket opened, starting noise session")
        noise_config, used_resume = self._build_noise_config_for_attempt()
        generation = self._connection_generation + 1
        self._connection_generation = generation

        async def send_wire(payload: bytes) -> None:
            if generation != self._connection_generation:
                raise ValueError("noise session replaced")
            await self._socket.send(payload)

        session = WaNoiseSession(send_wire, self._logger)
        self._noise_session = session
        try:
            await session.start(noise_config)
        except Exception as error:
            if generation != self._connection_generation:
                self._logger.debug(
                    "noise handshake of a replaced session ended",
                    {"message": str(to_error(error))},
                )
                return
            if used_resume:
                self._resume_handshake_failures += 1
                self._logger.warn(
                    "noise resume handshake failed, next attempt may fallback to full",
                    {
                        "failures": self._resume_handshake_failures,
                        "threshold": _defaults.NOISE_RESUME_FAILURES_BEFORE_FULL_HANDSHAKE,  # noqa: E501
                    },
                )
            self._noise_session = None
            raise error
        buffered = session.push_wire_chunk(b"")
        if generation != self._connection_generation:
            self._logger.debug("noise session replaced before it was established")
            return
        self._route_decoded_frames(buffered)
        self._resume_handshake_failures = 0
        self._last_server_static_key = session.get_server_static_key()
        self._connected = True
        self._reconnect_attempts = 0
        self._logger.debug("comms connected and noise session established")
        def _resolve(waiter: asyncio.Future[None]) -> None:
            if not waiter.done():
                waiter.set_result(None)

        self._drain_waiters(_resolve)

    async def _on_socket_closed(self, info: SocketCloseInfo) -> None:
        self._connected = False
        if self._noise_session is not None:
            self._noise_session.on_socket_closed(
                ConnectionError(f"socket closed ({info.code}:{info.reason})")
            )
        self._noise_session = None
        self.clear_pending_frames()
        self._pending_frames_overflow_closing = False
        if not self._started or self._prevent_retry:
            self._logger.trace("comms socket close ignored for reconnect")
            return
        if self._resume_in_flight:
            self._logger.trace("comms socket close while resume in flight")
            return
        on_restart = self._server_restart_hold
        if on_restart is not None:
            self._server_restart_hold = None
            self._logger.debug(
                "comms socket closed by server while held for restart",
                {"code": info.code, "reason": info.reason},
            )
            on_restart()
            return
        self._schedule_reconnect()
        self._logger.info(
            "socket closed, scheduling reconnect",
            {
                "code": info.code,
                "reason": info.reason,
                "reconnectAfterMs": self._config.reconnect_interval_ms,
                "reconnectAttempts": self._reconnect_attempts,
            },
        )

    async def _on_socket_error(self, error: Exception) -> None:
        self._logger.warn("socket runtime error", {"message": str(to_error(error))})

    def _on_socket_message(self, payload: bytes) -> None:
        self._last_inbound_at_ms = time.time() * 1000
        session = self._noise_session
        raw = bytes(payload)
        asyncio.ensure_future(self._run_chained(session, raw))

    async def _run_chained(
        self, session: WaNoiseSession | None, payload: bytes
    ) -> None:
        async with self._frame_lock:
            await self._process_socket_payload(session, payload)

    async def _handle_open_wrapper(self, _info: SocketOpenInfo) -> None:
        try:
            await self._on_socket_opened(_info)
        except Exception as error:
            self._connected = False
            self._logger.error(
            "noise handshake failed", {"message": str(to_error(error))}
        )
            await self._socket.close(4003, "noise_handshake_failed")

    async def _process_socket_payload(
        self, session: WaNoiseSession | None, payload: bytes
    ) -> None:
        if session is not self._noise_session:
            self._logger.trace(
                "socket payload dropped: noise session replaced",
                {"byteLength": len(payload)},
            )
            return
        if session is None:
            context = {
                "byteLength": len(payload),
                "started": self._started,
                "preventRetry": self._prevent_retry,
                "resumeInFlight": self._resume_in_flight,
            }
            if not self._started or self._prevent_retry or self._resume_in_flight:
                self._logger.debug(
                    "socket payload dropped: comms is tearing down", context
                )
            else:
                self._logger.warn(
                    "socket payload dropped: no active noise session", context
                )
            return
        try:
            frames = session.push_wire_chunk(payload)
            self._route_decoded_frames(frames)
        except Exception as error:
            if session is not self._noise_session:
                self._logger.trace(
                    "noise decode failure ignored: noise session replaced"
                )
                return
            normalized = to_error(error)
            self._logger.error(
                "failed to decode noise frame", {"message": str(normalized)}
            )
            if not self._started or self._prevent_retry or self._resume_in_flight:
                return
            self._logger.warn("resuming socket after noise decode failure")

            async def _resume() -> None:
                try:
                    await self.close_socket_and_resume()
                except Exception as resume_error:
                    self._logger.warn(
                        "failed to resume socket after noise decode failure",
                        {"message": str(to_error(resume_error))},
                    )

            asyncio.ensure_future(_resume())

    async def _on_decoded_frame(self, payload: bytes) -> None:
        if self._stanza_handler is None:
            return
        if not self._handling_requests:
            self._logger.trace(
                "comms frame queued until request handling starts",
                {"byteLength": len(payload)},
            )
            self._try_queue_pending_frames([payload], "decoded_frame")
            return
        try:
            frame = payload
            if self._inflate_frame is not None:
                inflated = self._inflate_frame(payload)
                if inspect.isawaitable(inflated):
                    inflated = await inflated
                frame = bytes(inflated)
            result = self._stanza_handler(frame)
            if inspect.isawaitable(result):
                await result
        except Exception as error:
            self._logger.error(
                "failed to handle incoming frame", {"message": str(to_error(error))}
            )

    async def _flush_pending_frames(self) -> None:
        if (
            not self._handling_requests
            or self._stanza_handler is None
            or not self._pending_frames
        ):
            return
        self._logger.debug(
            "flushing pending comms frames", {"count": len(self._pending_frames)}
        )
        buffered = self._pending_frames
        self._pending_frames = []
        self._pending_frames_byte_length = 0
        self._route_decoded_frames(buffered)

    def _route_decoded_frames(self, frames: list[bytes] | tuple[bytes, ...]) -> None:
        if not frames:
            return
        if not self._handling_requests or self._stanza_handler is None:
            self._logger.trace(
                "comms frame queued until request handling starts",
                {"count": len(frames)},
            )
            self._try_queue_pending_frames(list(frames), "decoded_batch")
            return
        for frame in frames:
            self._schedule_decoded_frame(frame)

    def clear_pending_frames(self) -> None:
        """Drop queued pre-request frames and reset the byte accounting."""
        self._pending_frames = []
        self._pending_frames_byte_length = 0

    def _try_queue_pending_frames(self, frames: list[bytes], source: str) -> bool:
        if not frames:
            return True
        incoming_bytes = sum(len(frame) for frame in frames)
        next_count = len(self._pending_frames) + len(frames)
        next_bytes = self._pending_frames_byte_length + incoming_bytes
        over_count = next_count > _PENDING_FRAMES_MAX_COUNT
        over_bytes = next_bytes > _PENDING_FRAMES_MAX_BYTES
        if over_count or over_bytes:
            self._logger.error(
                "pending comms frame buffer overflow",
                {
                    "source": source,
                    "currentCount": len(self._pending_frames),
                    "currentBytes": self._pending_frames_byte_length,
                    "incomingCount": len(frames),
                    "incomingBytes": incoming_bytes,
                    "maxCount": _PENDING_FRAMES_MAX_COUNT,
                    "maxBytes": _PENDING_FRAMES_MAX_BYTES,
                },
            )
            self.clear_pending_frames()
            self._schedule_pending_frames_overflow_close()
            return False
        self._pending_frames.extend(frames)
        self._pending_frames_byte_length = next_bytes
        return True

    def _schedule_pending_frames_overflow_close(self) -> None:
        if self._pending_frames_overflow_closing or self._prevent_retry:
            return
        self._pending_frames_overflow_closing = True

        async def _close() -> None:
            try:
                await self.close_socket_and_prevent_retry()
            except Exception as error:
                self._logger.warn(
                    "failed to close socket after pending frame overflow",
                    {"message": str(to_error(error))},
                )
            finally:
                self._pending_frames_overflow_closing = False

        asyncio.ensure_future(_close())

    def _schedule_decoded_frame(self, frame: bytes) -> None:
        async def _handle() -> None:
            await self._on_decoded_frame(frame)

        future = self._frame_handler_queue.enqueue(_handle)

        def _done(future: asyncio.Future[object]) -> None:
            if future.cancelled():
                return
            error = future.exception()
            if error is None:
                return
            if isinstance(error, BoundedTaskQueueFullError):
                if self._resume_in_flight:
                    self._logger.trace(
                        "frame handler queue is full, resume already in flight"
                    )
                    return
                self._logger.warn(
                    "frame handler queue is full, resuming socket to preserve bounds",
                    {
                        "pending": self._frame_handler_queue.pending(),
                        "inFlight": self._frame_handler_queue.in_flight(),
                    },
                )
                asyncio.ensure_future(self.close_socket_and_resume())
                return
            self._logger.error(
                "failed to enqueue decoded frame handler",
                {"message": str(to_error(error))},
            )

        future.add_done_callback(_done)

    def _schedule_reconnect(self) -> None:
        if self._reconnect_timer is not None:
            self._logger.trace("reconnect already scheduled")
            return
        self._logger.debug(
            "scheduling reconnect timer",
            {"intervalMs": self._config.reconnect_interval_ms},
        )
        loop = asyncio.get_running_loop()
        self._reconnect_timer = loop.call_later(
            self._config.reconnect_interval_ms / 1000, self._fire_reconnect
        )

    def _fire_reconnect(self) -> None:
        self._reconnect_timer = None
        asyncio.ensure_future(self._open_socket(True))

    def _clear_reconnect_timer(self) -> None:
        if self._reconnect_timer is None:
            return
        self._reconnect_timer.cancel()
        self._reconnect_timer = None

    def _remove_waiter(self, future: asyncio.Future[None]) -> None:
        for index, waiter in enumerate(self._waiters):
            if waiter.future is future:
                waiter.timer.cancel()
                del self._waiters[index]
                return

    def _drain_waiters(self, drain: Callable[[asyncio.Future[None]], None]) -> None:
        waiters = self._waiters
        self._waiters = []
        for waiter in reversed(waiters):
            waiter.timer.cancel()
            drain(waiter.future)

    def _build_noise_config_for_attempt(
        self,
    ) -> tuple[WaNoiseConfig, bool]:
        has_server_key = (
            self._config.noise.server_static_key is not None
            and len(self._config.noise.server_static_key) == 32
        )
        failures_before_full = _defaults.NOISE_RESUME_FAILURES_BEFORE_FULL_HANDSHAKE
        if has_server_key and self._resume_handshake_failures < failures_before_full:
            return self._config.noise, True
        if has_server_key:
            self._logger.info(
                "noise resume temporarily disabled after previous failure(s)",
                {"failures": self._resume_handshake_failures},
            )
        base = self._config.noise
        return (
            WaNoiseConfig(
                client_static_key_pair=base.client_static_key_pair,
                is_registered=base.is_registered,
                login_payload=base.login_payload,
                registration_payload=base.registration_payload,
                login_payload_config=base.login_payload_config,
                registration_payload_config=base.registration_payload_config,
                server_static_key=None,
                routing_info=base.routing_info,
                protocol_header=base.protocol_header,
                verify_certificate_chain=base.verify_certificate_chain,
                trusted_root_ca=base.trusted_root_ca,
            ),
            False,
        )

    def _reset_connection_state(
        self,
        *,
        started: bool,
        connected: bool,
        handling_requests: bool,
        prevent_retry: bool,
        resume_in_flight: bool,
        clear_handlers: bool = False,
        reject_waiters_error: Exception | None = None,
        reset_resume_handshake_failures: bool = True,
    ) -> None:
        self._started = started
        self._connected = connected
        self._handling_requests = handling_requests
        self._prevent_retry = prevent_retry
        self._resume_in_flight = resume_in_flight
        self._server_restart_hold = None
        if reset_resume_handshake_failures:
            self._resume_handshake_failures = 0
        discarded = self._noise_session
        self._noise_session = None
        self._connection_generation += 1
        if discarded is not None:
            discarded.on_socket_closed(ConnectionError("comms connection state reset"))
        self._last_inbound_at_ms = 0.0
        self.clear_pending_frames()
        self._pending_frames_overflow_closing = False
        if clear_handlers:
            self._stanza_handler = None
            self._inflate_frame = None
        self._clear_reconnect_timer()
        if reject_waiters_error is not None:
            error = reject_waiters_error

            def _reject(waiter: asyncio.Future[None]) -> None:
                if not waiter.done():
                    waiter.set_exception(error)

            self._drain_waiters(_reject)
