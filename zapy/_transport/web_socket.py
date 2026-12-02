"""WebSocket wrapper with failover, timeouts and stale-socket guards.

Mirrors ``src/transport/WaWebSocket.ts``. The underlying socket is created by
an injectable async factory (the default uses the ``websockets`` package);
tests inject fakes through the same seam.
"""

from __future__ import annotations

import asyncio
import inspect
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

from zapy._infra.log import Logger, get_logger
from zapy._protocol.defaults import CHAT_SOCKET_URLS
from zapy._protocol.nodes import WA_READY_STATES
from zapy._util.primitives import to_error


@dataclass(frozen=True, slots=True)
class SocketOpenInfo:
    """When the socket opened (``Date.now()`` ms at success)."""

    opened_at: float


@dataclass(frozen=True, slots=True)
class SocketCloseInfo:
    """How a socket closed."""

    code: int
    reason: str
    was_clean: bool


class RawWebSocket(Protocol):
    """The surface WaWebSocket needs from any socket implementation."""

    binary_type: str
    onopen: Callable[..., Any] | None
    onclose: Callable[..., Any] | None
    onerror: Callable[..., Any] | None
    onmessage: Callable[..., Any] | None

    @property
    def ready_state(self) -> int: ...

    def close(self, code: int = 1000, reason: str = "") -> Any: ...
    def send(self, data: bytes | str) -> Any: ...


RawWebSocketFactory = Callable[..., Awaitable[RawWebSocket]]


@dataclass
class WaSocketHandlers:
    """Lifecycle callbacks owned by ``WaComms``."""

    on_open: Callable[[SocketOpenInfo], Awaitable[None] | None] | None = None
    on_close: Callable[[SocketCloseInfo], Awaitable[None] | None] | None = None
    on_error: Callable[[Exception], Awaitable[None] | None] | None = None
    on_message: Callable[[bytes], Awaitable[None] | None] | None = None


@dataclass
class WaSocketConfig:
    """Connection settings (mirrors ``WaSocketConfig``)."""

    url: str | None = None
    urls: list[str] | None = None
    protocols: list[str] | None = None
    headers: dict[str, str] | None = None
    dispatcher: Any | None = None
    agent: Any | None = None
    timeout_interval_ms: float = 10_000
    raw_websocket_constructor: RawWebSocketFactory | None = None


def _resolve_socket_urls(config: WaSocketConfig) -> list[str]:
    if config.urls:
        unique: list[str] = []
        for url in config.urls:
            if url not in unique:
                unique.append(url)
        return unique
    if config.url:
        return [config.url]
    return list(CHAT_SOCKET_URLS)


class _PendingSocket:
    def __init__(self, url: str, socket: RawWebSocket) -> None:
        self.url = url
        self.socket = socket
        self.timer: asyncio.TimerHandle | None = None
        self.settled = False


class WaWebSocket:
    """Owns one logical socket across failover, timeouts and reconnects."""

    def __init__(self, config: WaSocketConfig, logger: Logger | None = None) -> None:
        self._config = config
        self._socket_urls = _resolve_socket_urls(config)
        self._logger = logger if logger is not None else get_logger(__name__)
        self._factory = config.raw_websocket_constructor or _default_raw_socket_factory
        self._handlers = WaSocketHandlers()
        self._connecting_sockets: set[RawWebSocket] = set()
        self._close_waiters: dict[int, list[Callable[[SocketCloseInfo], None]]] = {}
        self._socket: RawWebSocket | None = None
        self._socket_closing = False

    def set_handlers(self, handlers: WaSocketHandlers) -> None:
        self._handlers = handlers

    def is_open(self) -> bool:
        if self._socket is None:
            return False
        return self._socket.ready_state == WA_READY_STATES["OPEN"]

    def is_connecting(self) -> bool:
        if self._connecting_sockets:
            return True
        return (
            self._socket is not None
            and self._socket.ready_state == WA_READY_STATES["CONNECTING"]
        )

    async def open(self) -> SocketOpenInfo:
        """Connect; tries URLs in order (failover list races, first win stands)."""
        if self.is_open():
            self._logger.trace("socket open skipped: already open")
            return SocketOpenInfo(opened_at=time.time() * 1000)
        if self.is_connecting():
            raise ValueError("websocket is already connecting")
        self._logger.info("socket open start", {"urls": len(self._socket_urls)})
        if len(self._socket_urls) == 1:
            return await self._open_single(self._socket_urls[0])
        return await self._open_concurrently(self._socket_urls)

    async def close(self, code: int = 1000, reason: str = "") -> SocketCloseInfo | None:
        """Close the socket, resolving once the close handshake (or timeout) lands."""
        self._logger.debug("socket close requested", {"code": code, "reason": reason})
        socket = self._socket
        if socket is None:
            if self._connecting_sockets:
                for pending in list(self._connecting_sockets):
                    self._close_socket_safe(pending, code, reason)
                self._connecting_sockets.clear()
                return SocketCloseInfo(code=code, reason=reason, was_clean=True)
            return None
        if socket.ready_state == WA_READY_STATES["CLOSED"]:
            self._socket = None
            return SocketCloseInfo(code=code, reason=reason, was_clean=True)

        already_closing = self._socket_closing
        self._socket_closing = True
        loop = asyncio.get_running_loop()
        future: asyncio.Future[SocketCloseInfo] = loop.create_future()

        key = id(socket)

        def waiter(info: SocketCloseInfo) -> None:
            if not future.done():
                future.set_result(info)

        self._close_waiters.setdefault(key, []).append(waiter)

        def on_timeout() -> None:
            waiters = self._close_waiters.get(key)
            if waiters and waiter in waiters:
                waiters.remove(waiter)
                if not waiters:
                    del self._close_waiters[key]
            if not future.done():
                future.set_result(
                    SocketCloseInfo(code=code, reason=reason, was_clean=False)
                )

        timer = loop.call_later(self._config.timeout_interval_ms / 1000, on_timeout)

        def _done(_future: asyncio.Future[SocketCloseInfo]) -> None:
            timer.cancel()
            if self._socket is socket:
                self._socket = None

        future.add_done_callback(_done)
        if already_closing:
            return await future
        try:
            result = socket.close(code, reason)
            if inspect.isawaitable(result):
                await result
        except Exception as error:
            self._settle_close_waiters(
                socket, SocketCloseInfo(code=code, reason=reason, was_clean=False)
            )
            handler = self._handlers.on_error
            if handler is not None:
                self._fire_handler(handler(to_error(error)))
        return await future

    async def send(self, data: bytes | str) -> None:
        """Send binary (or text) on the open socket."""
        socket = self._socket
        if socket is None or socket.ready_state != WA_READY_STATES["OPEN"]:
            raise ValueError("websocket is not connected")
        result = socket.send(data)
        if inspect.isawaitable(result):
            await result

    async def _open_single(self, url: str) -> SocketOpenInfo:
        pending = await self._create_pending_socket(url)
        loop = asyncio.get_running_loop()
        future: asyncio.Future[SocketOpenInfo] = loop.create_future()

        def on_open() -> None:
            if not self._settle_pending_socket(pending):
                return
            future_settled = future.done()
            info = self._activate_pending_socket(pending, "socket open success")
            if not future_settled:
                future.set_result(info)

        def on_fail(error: Exception) -> None:
            if not self._settle_pending_socket(pending):
                return
            if self._socket is pending.socket:
                self._socket = None
            if not future.done():
                future.set_exception(error)

        self._bind_pending_socket(pending, on_open, on_fail)
        self._maybe_fire_open(pending, on_open)
        return await future

    async def _open_concurrently(self, urls: list[str]) -> SocketOpenInfo:
        results = await asyncio.gather(
            *(self._create_pending_socket(url) for url in urls), return_exceptions=True
        )
        pending_sockets: list[_PendingSocket] = []
        setup_error: Exception | None = None
        for result in results:
            if isinstance(result, BaseException):
                if setup_error is None:
                    setup_error = to_error(result)
                continue
            pending_sockets.append(result)
        if setup_error is not None:
            for entry in pending_sockets:
                if self._settle_pending_socket(entry):
                    self._close_socket_safe(entry.socket, 1000, "connect_setup_failed")
            raise setup_error

        loop = asyncio.get_running_loop()
        future: asyncio.Future[SocketOpenInfo] = loop.create_future()
        done = False
        failed_count = 0
        last_error: Exception | None = None

        def fail(entry: _PendingSocket, error: Exception) -> None:
            nonlocal done, failed_count, last_error
            if done or not self._settle_pending_socket(entry):
                return
            failed_count += 1
            last_error = error
            if failed_count == len(pending_sockets) and not future.done():
                done = True
                if last_error is not None:
                    future.set_exception(last_error)
                else:
                    future.set_exception(ValueError("websocket connect error"))

        def win(entry: _PendingSocket) -> None:
            nonlocal done
            if not self._settle_pending_socket(entry):
                return
            if done:
                self._close_socket_safe(entry.socket, 1000, "loser_socket")
                return
            done = True
            for other in pending_sockets:
                if other.socket is entry.socket:
                    continue
                if self._settle_pending_socket(other):
                    self._close_socket_safe(other.socket, 1000, "loser_socket")
            info = self._activate_pending_socket(
                entry, "socket open success (race winner)"
            )
            if not future.done():
                future.set_result(info)

        for entry in pending_sockets:
            def _win(entry: _PendingSocket = entry) -> None:
                win(entry)

            def _fail(error: Exception, entry: _PendingSocket = entry) -> None:
                fail(entry, error)

            self._bind_pending_socket(entry, on_open=_win, on_fail=_fail)
            self._maybe_fire_open(entry, _win)
        return await future

    async def _create_pending_socket(self, url: str) -> _PendingSocket:
        socket = await self._factory(
            url,
            protocols=self._config.protocols,
            headers=self._config.headers,
            dispatcher=self._config.dispatcher,
            agent=self._config.agent,
        )
        socket.binary_type = "arraybuffer"
        self._connecting_sockets.add(socket)
        return _PendingSocket(url=url, socket=socket)

    def _maybe_fire_open(
        self, entry: _PendingSocket, on_open: Callable[[], None]
    ) -> None:
        if entry.settled:
            return
        if entry.socket.ready_state == WA_READY_STATES["OPEN"]:
            on_open()

    def _bind_pending_socket(
        self,
        entry: _PendingSocket,
        on_open: Callable[[], None],
        on_fail: Callable[[Exception], None],
    ) -> None:
        loop = asyncio.get_running_loop()

        def on_timeout() -> None:
            self._logger.warn("socket connect timeout", {"url": entry.url})
            self._close_socket_safe(entry.socket, 4000, "connect_timeout")
            on_fail(ValueError(f"websocket connect timeout for {entry.url}"))

        entry.timer = loop.call_later(
            self._config.timeout_interval_ms / 1000, on_timeout
        )
        entry.socket.onopen = on_open

        def _on_error() -> None:
            self._handle_pending_error(entry, on_fail)

        entry.socket.onerror = _on_error
        def _on_close(event: object) -> None:
            self._handle_pending_close(entry, event, on_fail)

        entry.socket.onclose = _on_close

    def _handle_pending_error(
        self, entry: _PendingSocket, on_fail: Callable[[Exception], None]
    ) -> None:
        if entry.settled:
            self._logger.trace("settled pending socket error", {"url": entry.url})
        else:
            self._logger.warn("socket open error", {"url": entry.url})
        on_fail(ValueError(f"websocket connect error for {entry.url}"))

    def _handle_pending_close(
        self, entry: _PendingSocket, event: Any, on_fail: Callable[[Exception], None]
    ) -> None:
        info = self._to_close_info(event)
        if entry.settled:
            self._logger.trace(
                "settled pending socket closed",
                {"url": entry.url, "code": info.code, "reason": info.reason},
            )
        else:
            self._logger.warn(
                "socket closed before open",
                {"url": entry.url, "code": info.code, "reason": info.reason},
            )
        on_fail(
            ValueError(
                f"websocket closed before open ({info.code}:{info.reason})"
                f" for {entry.url}"
            )
        )

    def _settle_pending_socket(self, entry: _PendingSocket) -> bool:
        if entry.settled:
            return False
        entry.settled = True
        if entry.timer is not None:
            entry.timer.cancel()
            entry.timer = None
        self._connecting_sockets.discard(entry.socket)
        return True

    def _activate_pending_socket(
        self, entry: _PendingSocket, message: str
    ) -> SocketOpenInfo:
        info = SocketOpenInfo(opened_at=time.time() * 1000)
        self._socket = entry.socket
        self._socket_closing = False
        self._bind_runtime_handlers(entry.socket)
        self._logger.info(message, {"url": entry.url})
        handler = self._handlers.on_open
        if handler is not None:
            self._fire_handler(handler(info))
        return info

    def _bind_runtime_handlers(self, socket: RawWebSocket) -> None:
        def _on_message(data: object) -> None:
            self._fire_handler(self._handle_message(socket, data))

        def _on_error(_event: object) -> None:
            self._handle_runtime_error(socket)

        def _on_close(event: object) -> None:
            self._handle_runtime_close(socket, event)

        socket.onmessage = _on_message
        socket.onerror = _on_error
        socket.onclose = _on_close

    def _is_deliverable(self, socket: RawWebSocket) -> bool:
        return self._socket is socket and not self._socket_closing

    async def _handle_message(self, socket: RawWebSocket, data: Any) -> None:
        try:
            payload = await self._normalize_payload(data)
            if payload is None:
                self._logger.trace("socket message ignored: unsupported payload shape")
                return
            if not self._is_deliverable(socket):
                self._logger.trace("socket message ignored: stale or closing socket")
                return
            on_message = self._handlers.on_message
            if on_message is not None:
                await _maybe_await(on_message(payload))
        except Exception as error:
            normalized = to_error(error)
            self._logger.error(
                "socket message handling failed", {"message": str(normalized)}
            )
            on_error = self._handlers.on_error
            if on_error is not None:
                self._fire_handler(on_error(normalized))

    async def _normalize_payload(self, data: Any) -> bytes | None:
        if isinstance(data, bytes):
            return data
        if isinstance(data, bytearray):
            return bytes(data)
        if isinstance(data, memoryview):
            return data.tobytes()
        if isinstance(data, str):
            return data.encode("utf-8")
        if hasattr(data, "array_buffer") and callable(data.array_buffer):
            buffer = await data.array_buffer()
            if isinstance(buffer, (bytes, bytearray, memoryview)):
                return bytes(buffer)
            return None
        return None

    def _handle_runtime_error(self, socket: RawWebSocket) -> None:
        if socket is not self._socket:
            self._logger.trace("socket runtime error ignored: stale socket")
            return
        self._logger.warn("socket runtime error event")
        handler = self._handlers.on_error
        if handler is not None:
            self._fire_handler(handler(ValueError("websocket runtime error")))

    def _handle_runtime_close(self, socket: RawWebSocket, event: Any) -> None:
        info = self._to_close_info(event)
        if socket is not self._socket:
            self._logger.debug(
                "stale socket closed",
                {"code": info.code, "reason": info.reason, "wasClean": info.was_clean},
            )
            self._settle_close_waiters(socket, info)
            return
        self._logger.info(
            "socket runtime closed",
            {"code": info.code, "reason": info.reason, "wasClean": info.was_clean},
        )
        self._socket = None
        self._settle_close_waiters(socket, info)
        handler = self._handlers.on_close
        if handler is not None:
            self._fire_handler(handler(info))

    def _to_close_info(self, event: Any) -> SocketCloseInfo:
        if isinstance(event, dict):
            code = event.get("code")
            reason = event.get("reason")
            was_clean = event.get("was_clean", event.get("wasClean", False))
        else:
            code = getattr(event, "code", None)
            reason = getattr(event, "reason", None)
            was_clean = getattr(event, "was_clean", getattr(event, "wasClean", False))
        return SocketCloseInfo(
            code=code if isinstance(code, int) else 1000,
            reason=reason if isinstance(reason, str) else "",
            was_clean=was_clean is True,
        )

    def _settle_close_waiters(
        self, socket: RawWebSocket, info: SocketCloseInfo
    ) -> None:
        waiters = self._close_waiters.pop(id(socket), None)
        if not waiters:
            return
        for waiter in waiters:
            waiter(info)

    def _close_socket_safe(self, socket: RawWebSocket, code: int, reason: str) -> None:
        try:
            result = socket.close(code, reason)
            if inspect.isawaitable(result):
                asyncio.ensure_future(result)
        except Exception as error:
            self._logger.trace(
                "socket close ignored",
                {"code": code, "reason": reason, "message": str(to_error(error))},
            )

    def _fire_handler(self, awaitable: Any) -> None:
        if inspect.isawaitable(awaitable):
            asyncio.ensure_future(awaitable)


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


async def _default_raw_socket_factory(
    url: str,
    protocols: list[str] | None = None,
    headers: dict[str, str] | None = None,
    dispatcher: Any = None,
    agent: Any = None,
) -> RawWebSocket:
    """Open a real socket with the ``websockets`` package."""
    from websockets.asyncio.client import connect

    extra: dict[str, Any] = {}
    if protocols:
        extra["subprotocols"] = protocols
    if headers:
        extra["additional_headers"] = headers
    connection = await connect(url, **extra)
    return _WebsocketsAdapter(connection)


class _WebsocketsAdapter:
    """Adapts a ``websockets`` client connection to the raw-socket surface."""

    def __init__(self, connection: Any) -> None:
        self._connection = connection
        self.binary_type = "arraybuffer"
        self.onopen: Callable[[], None] | None = None
        self.onclose: Callable[[dict[str, Any]], None] | None = None
        self.onerror: Callable[[], None] | None = None
        self.onmessage: Callable[[Any], None] | None = None
        self._recv_task: asyncio.Task[None] | None = None

    @property
    def ready_state(self) -> int:
        return int(self._connection.state.value)

    def _ensure_recv_loop(self) -> None:
        if self._recv_task is None:
            self._recv_task = asyncio.ensure_future(self._recv_loop())

    async def _recv_loop(self) -> None:
        try:
            async for message in self._connection:
                on_message = self.onmessage
                if on_message is not None:
                    on_message(message)
        except Exception:
            on_error = self.onerror
            if on_error is not None:
                on_error()
        finally:
            code = getattr(self._connection, "close_code", None)
            reason = getattr(self._connection, "close_reason", None) or ""
            on_close = self.onclose
            if on_close is not None:
                on_close(
                    {"code": code, "reason": reason, "was_clean": code == 1000}
                )

    def close(self, code: int = 1000, reason: str = "") -> Any:
        return self._connection.close(code, reason)

    def send(self, data: bytes | str) -> Any:
        return self._connection.send(data)

    def __setattr__(self, name: str, value: Any) -> None:
        object.__setattr__(self, name, value)
        if name in ("onmessage", "onclose", "onerror") and value is not None:
            self._ensure_recv_loop()
