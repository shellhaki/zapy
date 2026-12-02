"""Stream-control handler tests (mirrors the dispatch in ``WaClient``).

Covers force-login / force-logout / replaced / device-removed / ack /
xml-not-well-formed / other / xmlstreamend branches.
"""

from __future__ import annotations

from zapy._client.coordinators.stream_control import (
    WaStreamControlNodeResult,
    create_stream_control_handler,
)
from zapy._infra.log import create_noop_logger


class Harness:
    def __init__(self, pairing_restart: bool = False) -> None:
        self.disconnects: list[tuple[str, bool, int | None]] = []
        self.connects: list[str] = []
        self.clears = 0
        self.media_clears = 0
        self.socket_resumes = 0
        self.stops = 0
        self.pairing_restart = pairing_restart

        class _Comms:
            harness = self

            async def stop_comms(self) -> None:
                self.harness.stops += 1

            async def close_socket_and_resume(self) -> None:
                self.harness.socket_resumes += 1

        self.comms = _Comms()
        self.handler = create_stream_control_handler(
            logger=create_noop_logger(),
            get_comms=lambda: self.comms,
            clear_pending_queries=self._clear,
            clear_media_conn_cache=self._clear_media,
            disconnect=self._disconnect,
            clear_stored_credentials=self._clear_stored,
            connect=self._connect,
            handle_pairing_restart=lambda: self.pairing_restart,
        )

    def _clear(self, error: Exception) -> None:
        self.clears += 1

    def _clear_media(self) -> None:
        self.media_clears += 1

    async def _disconnect(self, reason: str, is_logout: bool, code: int | None) -> None:
        self.disconnects.append((reason, is_logout, code))

    async def _clear_stored(self) -> None:
        self.clears += 10

    async def _connect(self, reason: str) -> None:
        self.connects.append(reason)


async def test_stream_force_login_disconnects_and_reconnects() -> None:
    harness = Harness()
    await harness.handler.handle_stream_control_result(
        WaStreamControlNodeResult(kind="stream_error_code", code=515)
    )
    assert harness.disconnects == [("stream_error_force_login", False, 515)]
    assert harness.connects == ["reconnected"]


async def test_stream_force_login_claimed_by_pairing_restart() -> None:
    harness = Harness(pairing_restart=True)
    await harness.handler.handle_stream_control_result(
        WaStreamControlNodeResult(kind="stream_error_code", code=515)
    )
    assert harness.disconnects == []
    assert harness.connects == []
    assert harness.socket_resumes == 0


async def test_stream_force_logout_disconnects_and_restarts_backend() -> None:
    harness = Harness()
    await harness.handler.handle_stream_control_result(
        WaStreamControlNodeResult(kind="stream_error_code", code=516)
    )
    assert harness.disconnects == [("stream_error_force_logout", True, 516)]
    assert harness.connects == ["reconnected"]


async def test_stream_replaced_disconnects_without_restart() -> None:
    harness = Harness()
    await harness.handler.handle_stream_control_result(
        WaStreamControlNodeResult(kind="stream_error_replaced")
    )
    assert harness.disconnects == [("stream_error_replaced", False, None)]
    assert harness.connects == []


async def test_stream_device_removed_logs_out_without_restart() -> None:
    harness = Harness()
    await harness.handler.handle_stream_control_result(
        WaStreamControlNodeResult(kind="stream_error_device_removed")
    )
    assert harness.disconnects == [("stream_error_device_removed", True, None)]
    assert harness.connects == []


async def test_stream_other_codes_resume_socket() -> None:
    harness = Harness()
    await harness.handler.handle_stream_control_result(
        WaStreamControlNodeResult(kind="stream_error_code", code=500)
    )
    assert harness.disconnects == []
    assert harness.socket_resumes == 1
    assert harness.media_clears == 1


async def test_stream_ack_resumes_socket() -> None:
    harness = Harness()
    await harness.handler.handle_stream_control_result(
        WaStreamControlNodeResult(kind="stream_error_ack", id="ack-1")
    )
    assert harness.socket_resumes == 1


async def test_stream_xml_not_well_formed_resumes_socket() -> None:
    harness = Harness()
    await harness.handler.handle_stream_control_result(
        WaStreamControlNodeResult(kind="stream_error_xml_not_well_formed")
    )
    assert harness.socket_resumes == 1


async def test_stream_other_resumes_socket() -> None:
    harness = Harness()
    await harness.handler.handle_stream_control_result(
        WaStreamControlNodeResult(kind="stream_error_other")
    )
    assert harness.socket_resumes == 1


async def test_stream_xmlstreamend_is_ignored() -> None:
    harness = Harness()
    await harness.handler.handle_stream_control_result(
        WaStreamControlNodeResult(kind="xmlstreamend")
    )
    assert harness.disconnects == []
    assert harness.connects == []
    assert harness.socket_resumes == 0


async def test_stream_unknown_kind_is_ignored() -> None:
    harness = Harness()
    await harness.handler.handle_stream_control_result(
        WaStreamControlNodeResult(kind="bogus")
    )
    assert harness.disconnects == []
    assert harness.socket_resumes == 0
