"""Port of ``src/transport/noise/__tests__/noise-session.test.ts``."""

from __future__ import annotations

import asyncio
import time

import pytest

from zapy._crypto.curves.x25519 import X25519
from zapy._transport.noise import constants as _noise_constants
from zapy._transport.noise.session import WaNoiseSession
from zapy._transport.noise.types import WaNoiseConfig


async def _start_pending_handshake(
    timeout_ms: float = 50,
) -> tuple[WaNoiseSession, asyncio.Task[None]]:
    sent: list[bytes] = []

    async def send_wire(payload: bytes) -> None:
        sent.append(bytes(payload))

    session = WaNoiseSession(send_wire, handshake_frame_timeout_ms=timeout_ms)
    started = asyncio.ensure_future(
        session.start(
            WaNoiseConfig(
                client_static_key_pair=X25519.generate_key_pair(),
                is_registered=False,
                registration_payload=b"\x01",
            )
        )
    )
    deadline = time.monotonic() + 2
    while session._handshake_waiter is None:
        if time.monotonic() > deadline:
            raise TimeoutError("timed out waiting for the handshake waiter")
        await asyncio.sleep(0)
    assert sent, "expected the client hello to be sent"
    assert bytes(sent[0][:4]) == bytes(_noise_constants.WA_PROTO_HEADER)
    return session, started


async def test_session_clears_pending_waiter_when_handshake_frame_times_out() -> None:
    session, started = await _start_pending_handshake()
    with pytest.raises(TimeoutError, match="noise handshake frame timeout"):
        await started
    assert session._handshake_waiter is None
    assert session._handshake_rejecter is None


async def test_session_rejects_pending_handshake_right_away_on_socket_closed() -> None:
    session, started = await _start_pending_handshake()
    session.on_socket_closed(ConnectionError("socket went away"))
    with pytest.raises(ConnectionError, match="socket went away"):
        await started
    assert session._handshake_waiter is None
    assert session._handshake_rejecter is None


async def test_session_fails_next_handshake_wait_after_socket_closed() -> None:
    async def send_wire(payload: bytes) -> None:
        return None

    session = WaNoiseSession(send_wire, handshake_frame_timeout_ms=50)
    started = asyncio.ensure_future(
        session.start(
            WaNoiseConfig(
                client_static_key_pair=X25519.generate_key_pair(),
                is_registered=False,
                registration_payload=b"\x01",
            )
        )
    )
    session.on_socket_closed(ConnectionError("closed during setup"))
    with pytest.raises(ConnectionError, match="closed during setup"):
        await started
