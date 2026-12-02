"""Layer 4 integration: live ``WaComms`` + Noise + IQ against the TS fake server.

Needs Node.js and the pinned TS oracle (``ZAPO_ORACLE`` or a sibling ``zapo``
checkout) with ``ws`` installed in ``packages/fake-server``. Marked
``integration`` so unit runs can skip it::

    pytest -m "not integration"
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from zapy._crypto.curves.types import SignalKeyPair
from zapy._crypto.curves.x25519 import X25519
from zapy._infra.log import create_noop_logger
from zapy._signal.types import RegistrationInfo, SignedPreKeyRecord
from zapy._transport.comms import WaComms, WaCommsConfig
from zapy._transport.keepalive.keep_alive import WaKeepAlive, WaKeepAliveOptions
from zapy._transport.node.orchestrator import WaNodeOrchestrator
from zapy._transport.node.query import build_iq_node
from zapy._transport.noise.cert import WaNoiseRootCa
from zapy._transport.noise.client_payload import build_registration_payload
from zapy._transport.noise.types import WaNoiseConfig, WaRegistrationPayloadConfig
from zapy._transport.node.transport import WaNodeTransport
from zapy._transport.types import BinaryNode
from zapy._util.bytes import hex_to_bytes

pytestmark = pytest.mark.integration

def _default_oracle() -> Path:
    """TS oracle checkout: ``ZAPO_ORACLE`` or a sibling ``zapo`` directory."""
    env = os.environ.get("ZAPO_ORACLE")
    if env:
        return Path(env)
    root = Path(__file__).resolve().parents[2]
    return (root.parent / "zapo").resolve()


_ROOT = Path(__file__).resolve().parents[2]
_ORACLE = _default_oracle()
_RUNNER = _ROOT / "tools" / "fake_server_runner" / "run.mjs"


def _read_server_info(
    ready_path: Path, proc: subprocess.Popen[bytes]
) -> dict[str, Any]:
    """Wait for the runner's JSON line; include its whole log on failure."""
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        if ready_path.exists():
            try:
                line = ready_path.read_text(encoding="utf-8").strip().split("\n", 1)[0]
            except OSError:
                line = ""
            if line.startswith("{"):
                try:
                    data = json.loads(line)
                except ValueError:
                    data = None
                if isinstance(data, dict) and "url" in data:
                    result: dict[str, Any] = data
                    return result
        if proc.poll() is not None:
            log = ""
            if ready_path.exists():
                log = ready_path.read_text(encoding="utf-8", errors="replace")[-2000:]
            raise RuntimeError(
                f"fake server exited early (code {proc.returncode}): {log!r}"
            )
        time.sleep(0.2)
    raise TimeoutError("timed out waiting for the fake server ready line")


@pytest.fixture(scope="module")
def fake_server(tmp_path_factory: Any) -> Any:
    """Launch the TS fake server; yields ``{"url": ..., "root_ca": WaNoiseRootCa}``."""
    workdir = tmp_path_factory.mktemp("fake-server")
    ready_path = workdir / "ready.json"
    log_path = workdir / "server.log"
    log_file = log_path.open("wb")
    proc = subprocess.Popen(
        ["npx", "--yes", "tsx", str(_RUNNER), str(ready_path)],
        cwd=_ORACLE / "packages" / "fake-server",
        stdout=log_file,
        stderr=subprocess.STDOUT,
        env={**os.environ, "ZAPO_ORACLE": str(_ORACLE)},
    )
    try:
        try:
            info = _read_server_info(ready_path, proc)
        except (RuntimeError, TimeoutError) as error:
            log_file.flush()
            extra = log_path.read_text(encoding="utf-8", errors="replace")[-3000:]
            raise RuntimeError(f"{error}\n--- server log ---\n{extra}") from error
        yield {
            "url": info["url"],
            "root_ca": WaNoiseRootCa(
                public_key=hex_to_bytes(info["rootCaPublicKeyHex"]),
                serial=int(info["serial"]),
            ),
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
        log_file.close()


def _fresh_identity() -> tuple[SignalKeyPair, SignalKeyPair, bytes]:
    identity = X25519.generate_key_pair()
    signed_pre = X25519.generate_key_pair()
    signature = bytes(64)
    return identity, signed_pre, signature


async def _connect(
    fake_server: Any,
) -> tuple[WaComms, WaNodeOrchestrator, WaNodeTransport]:
    identity, signed_pre, signature = _fresh_identity()
    registration = build_registration_payload(
        WaRegistrationPayloadConfig(
            registration_info=RegistrationInfo(
                registration_id=123, identity_key_pair=identity
            ),
            signed_pre_key=SignedPreKeyRecord(
                key_id=7, key_pair=signed_pre, signature=signature, uploaded=False
            ),
        )
    )
    comms = WaComms(
        WaCommsConfig(
            urls=[fake_server["url"]],
            noise=WaNoiseConfig(
                client_static_key_pair=X25519.generate_key_pair(),
                is_registered=False,
                registration_payload=registration,
                verify_certificate_chain=True,
                trusted_root_ca=fake_server["root_ca"],
            ),
        ),
        create_noop_logger(),
    )
    transport = WaNodeTransport(create_noop_logger())
    orchestrator = WaNodeOrchestrator(
        logger=create_noop_logger(), send_node=transport.send_node
    )

    async def handle_stanza(frame: bytes) -> None:
        await transport.dispatch_incoming_frame(
            frame, orchestrator.handle_incoming_node
        )

    transport.bind_comms(comms)
    comms.start_comms(handle_stanza)
    await comms.wait_for_connection(60_000)
    comms.start_handling_requests()
    return comms, orchestrator, transport


async def test_connect_handshake_and_ping_round_trip(fake_server: Any) -> None:
    comms, orchestrator, _transport = await _connect(fake_server)
    try:
        assert comms.get_comms_state().connected is True
        assert comms.get_server_static_key() is not None
        response = await orchestrator.query(
            build_iq_node("get", "s.whatsapp.net", "w:p"), timeout_ms=15_000
        )
        assert response.attrs.get("type") == "result"
    finally:
        await comms.stop_comms()


async def test_keepalive_pings_against_fake_server(fake_server: Any) -> None:
    comms, orchestrator, _transport = await _connect(fake_server)
    ping_count = 0
    real_query = orchestrator.query

    async def counting_query(
        node: BinaryNode, timeout_ms: float = 0
    ) -> BinaryNode:
        nonlocal ping_count
        ping_count += 1
        return await real_query(node, timeout_ms)

    class _CountingOrchestrator:
        def has_pending(self) -> bool:
            return orchestrator.has_pending()

        def clear_pending(self, reason: Exception) -> None:
            orchestrator.clear_pending(reason)

        async def query(self, node: BinaryNode, timeout_ms: float = 0) -> BinaryNode:
            return await counting_query(node, timeout_ms)

    keep_alive = WaKeepAlive(
        WaKeepAliveOptions(
            logger=create_noop_logger(),
            node_orchestrator=_CountingOrchestrator(),
            get_comms=lambda: comms,
            interval_ms=200,
            timeout_ms=5_000,
            jitter_ratio=0,
            min_jitter_ms=0,
        )
    )
    try:
        keep_alive.start()
        await asyncio.sleep(1.0)
        assert ping_count >= 2
    finally:
        keep_alive.stop()
        await comms.stop_comms()


async def test_query_timeout_against_silent_server(fake_server: Any) -> None:
    comms, orchestrator, _transport = await _connect(fake_server)
    try:
        with pytest.raises(TimeoutError, match="query timeout"):
            await orchestrator.query(
                build_iq_node("get", "s.whatsapp.net", "w:test-no-such-handler"),
                timeout_ms=2_000,
            )
        assert orchestrator.has_pending() is False
    finally:
        await comms.stop_comms()
