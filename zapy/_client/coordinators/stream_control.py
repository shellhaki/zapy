"""Stream-control coordinator (mirrors ``WaStreamControlCoordinator``).

Reacts to ``stream:error`` / ``xmlstreamend`` nodes: force-login restart,
logout, replaced/device-removed teardown, or a socket resume. A pairing
restart owns the ``stream:error`` 515 force-login while its window is open.

TEMPORARY: the stream-signaling constants and result shapes below are
verbatim copies of ``src/protocol/stream.ts`` /
``src/transport/stream/parse.ts``. They move to ``zapy._protocol`` /
``zapy._transport`` once those layers land.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Protocol

from zapy._infra.log import Logger
from zapy._util.primitives import to_error

# Verbatim ``src/protocol/stream.ts``.
STREAM_ERROR_TAG: str = "stream:error"
XML_STREAM_END_TAG: str = "xmlstreamend"
CONFLICT_TAG: str = "conflict"
ACK_TAG: str = "ack"
XML_NOT_WELL_FORMED_TAG: str = "xml-not-well-formed"
REPLACED_TYPE: str = "replaced"
FORCE_LOGIN_CODE: int = 515
FORCE_LOGOUT_CODE: int = 516

# Verbatim ``src/protocol/stream.ts`` (disconnect / connection reasons).
DISCONNECT_CLIENT_DISCONNECTED: str = "client_disconnected"
DISCONNECT_COMMS_STOPPED: str = "comms_stopped"
DISCONNECT_STREAM_ERROR_REPLACED: str = "stream_error_replaced"
DISCONNECT_STREAM_ERROR_DEVICE_REMOVED: str = "stream_error_device_removed"
DISCONNECT_STREAM_ERROR_ACK: str = "stream_error_ack"
DISCONNECT_STREAM_ERROR_XML_NOT_WELL_FORMED: str = "stream_error_xml_not_well_formed"
DISCONNECT_STREAM_ERROR_OTHER: str = "stream_error_other"
DISCONNECT_STREAM_ERROR_FORCE_LOGIN: str = "stream_error_force_login"
DISCONNECT_STREAM_ERROR_FORCE_LOGOUT: str = "stream_error_force_logout"
CONNECTION_REASON_RECONNECTED: str = "reconnected"


@dataclass(frozen=True, slots=True)
class WaStreamControlNodeResult:
    """Parsed stream-control node: kind plus optional code/id."""

    kind: str = ""
    code: int | None = None
    id: str | None = None


class WaCommsControlLike(Protocol):
    """Comms surface used by the stream-control handler."""

    async def stop_comms(self) -> None: ...
    async def close_socket_and_resume(self) -> None: ...


class WaStreamControlHandler(Protocol):
    """Handles one parsed stream-control node result."""

    async def handle_stream_control_result(
        self, result: WaStreamControlNodeResult
    ) -> None: ...


def create_stream_control_handler(
    *,
    logger: Logger,
    get_comms: Callable[[], WaCommsControlLike | None],
    clear_pending_queries: Callable[[Exception], None],
    clear_media_conn_cache: Callable[[], None],
    disconnect: Callable[[str, bool, int | None], Awaitable[None]],
    clear_stored_credentials: Callable[[], Awaitable[None]],
    connect: Callable[[str], Awaitable[None]],
    handle_pairing_restart: Callable[[], bool],
) -> WaStreamControlHandler:
    """Build a stream-control handler from its lifecycle dependencies."""
    lifecycle_task: asyncio.Task[None] | None = None

    def _run_lifecycle(
        reason: str, action: Callable[[], Awaitable[None]]
    ) -> asyncio.Task[None]:
        nonlocal lifecycle_task
        if lifecycle_task is not None and not lifecycle_task.done():
            logger.debug("stream-control lifecycle already running", {"reason": reason})
            return lifecycle_task

        async def _run() -> None:
            await action()

        lifecycle_task = asyncio.ensure_future(_run())
        return lifecycle_task

    async def _restart_backend(reason: str) -> None:
        logger.info("restarting backend after stream control", {"reason": reason})
        try:
            await connect(CONNECTION_REASON_RECONNECTED)
        except Exception as error:
            normalized = to_error(error)
            logger.warn(
                "failed to restart backend after stream control",
                {
                    "reason": reason,
                    "message": normalized.args[0] if normalized.args else "",
                },
            )

    async def _resume_socket(reason: str) -> None:
        comms = get_comms()
        if comms is None:
            return
        logger.info("resuming socket due to stream control node", {"reason": reason})
        clear_pending_queries(ValueError(f"socket resume requested by {reason}"))
        clear_media_conn_cache()
        try:
            await comms.close_socket_and_resume()
        except Exception as error:
            normalized = to_error(error)
            logger.warn(
                "failed to resume socket for stream control node",
                {
                    "reason": reason,
                    "message": normalized.args[0] if normalized.args else "",
                },
            )

    def _stop_comms_immediately() -> None:
        comms = get_comms()
        if comms is None:
            return
        task = asyncio.ensure_future(comms.stop_comms())
        task.add_done_callback(_swallow_outcome)

    async def _force_login(code: int | None) -> None:
        reason = DISCONNECT_STREAM_ERROR_FORCE_LOGIN
        _stop_comms_immediately()
        await _run_lifecycle(
            reason,
            lambda: _do_force_login(reason, code),
        )

    async def _do_force_login(reason: str, code: int | None) -> None:
        logger.warn(
            "received forced login stream error; reconnecting, keeping credentials",
            {"code": code},
        )
        await disconnect(reason, False, code)
        await _restart_backend(reason)

    async def _disconnect_due_to_error(reason: str, code: int | None) -> None:
        _stop_comms_immediately()

        async def _run() -> None:
            logger.warn("disconnecting due to stream control node", {"reason": reason})
            await disconnect(reason, False, code)

        await _run_lifecycle(reason, _run)

    async def _logout_due_to_error(
        reason: str, code: int | None, should_restart_backend: bool
    ) -> None:
        _stop_comms_immediately()

        async def _run() -> None:
            logger.warn(
                "logging out due to stream control node",
                {"reason": reason, "shouldRestartBackend": should_restart_backend},
            )
            await disconnect(reason, True, code)
            await clear_stored_credentials()
            if should_restart_backend:
                await _restart_backend(reason)

        await _run_lifecycle(reason, _run)

    class _Handler:
        async def handle_stream_control_result(
            self, result: WaStreamControlNodeResult
        ) -> None:
            kind = result.kind
            if kind == XML_STREAM_END_TAG:
                logger.info("received xmlstreamend stanza")
                return
            if kind == "stream_error_code":
                code = result.code
                if code == FORCE_LOGIN_CODE and handle_pairing_restart():
                    logger.info(
                        "stream:error force login claimed by the pairing restart"
                    )
                    return
                logger.warn("received stream:error with code", {"code": code})
                if code is not None and 500 <= code < 600:
                    if code == FORCE_LOGIN_CODE:
                        await _force_login(code)
                        return
                    if code == FORCE_LOGOUT_CODE:
                        await _logout_due_to_error(
                            DISCONNECT_STREAM_ERROR_FORCE_LOGOUT, code, True
                        )
                        return
                await _resume_socket(f"stream_error_code_{code}")
                return
            if kind == DISCONNECT_STREAM_ERROR_REPLACED:
                logger.warn("received stream:error replaced, stopping client")
                await _disconnect_due_to_error(DISCONNECT_STREAM_ERROR_REPLACED, None)
                return
            if kind == DISCONNECT_STREAM_ERROR_DEVICE_REMOVED:
                logger.warn("received stream:error device removed, logging out")
                await _logout_due_to_error(
                    DISCONNECT_STREAM_ERROR_DEVICE_REMOVED, None, False
                )
                return
            if kind == DISCONNECT_STREAM_ERROR_ACK:
                logger.warn("received stream:error ack", {"id": result.id})
                await _resume_socket(DISCONNECT_STREAM_ERROR_ACK)
                return
            if kind == DISCONNECT_STREAM_ERROR_XML_NOT_WELL_FORMED:
                logger.warn("received stream:error xml-not-well-formed")
                await _resume_socket(DISCONNECT_STREAM_ERROR_XML_NOT_WELL_FORMED)
                return
            if kind == DISCONNECT_STREAM_ERROR_OTHER:
                logger.warn("received stream:error other")
                await _resume_socket(DISCONNECT_STREAM_ERROR_OTHER)
                return
            return

    return _Handler()


def _swallow_outcome(task: asyncio.Task[object]) -> None:
    """Drop a fire-and-forget stop outcome (failures are already handled)."""
    if not task.cancelled():
        task.exception()


__all__ = [
    "ACK_TAG",
    "CONFLICT_TAG",
    "CONNECTION_REASON_RECONNECTED",
    "DISCONNECT_STREAM_ERROR_ACK",
    "DISCONNECT_STREAM_ERROR_DEVICE_REMOVED",
    "DISCONNECT_STREAM_ERROR_FORCE_LOGIN",
    "DISCONNECT_STREAM_ERROR_FORCE_LOGOUT",
    "DISCONNECT_STREAM_ERROR_OTHER",
    "DISCONNECT_STREAM_ERROR_REPLACED",
    "DISCONNECT_STREAM_ERROR_XML_NOT_WELL_FORMED",
    "FORCE_LOGIN_CODE",
    "FORCE_LOGOUT_CODE",
    "REPLACED_TYPE",
    "STREAM_ERROR_TAG",
    "XML_NOT_WELL_FORMED_TAG",
    "XML_STREAM_END_TAG",
    "WaStreamControlHandler",
    "WaStreamControlNodeResult",
    "create_stream_control_handler",
]
