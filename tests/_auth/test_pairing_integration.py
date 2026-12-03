"""Layer 5 integration: QR pairing against the TS fake server's pairing driver.

Spawns the fake server in pairing mode, connects a fresh ``WaAuthClient``,
and drives the full arc: pair-device refs → QR → pair-success credentials →
``stream:error`` 515 (the post-pairing restart trigger). Needs Node.js and
the pinned TS oracle; marked ``integration`` so unit runs skip it.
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

from zapy._auth.auth_client import (
    WaAuthClient,
    WaAuthClientCallbacks,
    WaAuthClientDeps,
)
from zapy._auth.types import (
    WaAuthClientOptions,
    WaAuthCredentials,
    WaAuthSocketOptions,
)
from zapy._infra.log import create_noop_logger
from zapy._store.memory import WaPreKeyMemoryStore, WaSignalMemoryStore
from zapy._transport.comms import WaComms
from zapy._transport.node.orchestrator import WaNodeOrchestrator
from zapy._transport.node.transport import WaNodeTransport
from zapy._transport.noise.cert import WaNoiseRootCa
from zapy._transport.types import BinaryNode
from zapy._util.bytes import hex_to_bytes

pytestmark = pytest.mark.integration

DEVICE_JID = "5511999999999@s.whatsapp.net"
DEVICE_LID = "111222333@lid"
DEVICE_PLATFORM = "android"


def _default_oracle() -> Path:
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


def _write_material(
    path: Path, adv_secret: bytes, identity_pub: bytes, ready: bool
) -> None:
    path.write_text(
        json.dumps(
            {
                "advSecretHex": bytes(adv_secret).hex(),
                "identityPubHex": bytes(identity_pub).hex(),
                "ready": ready,
            }
        ),
        encoding="utf-8",
    )


class _MemoryAuthStore:
    def __init__(self) -> None:
        self.current: WaAuthCredentials | None = None

    async def load(self) -> WaAuthCredentials | None:
        return self.current

    async def save(self, credentials: WaAuthCredentials) -> None:
        self.current = credentials

    async def clear(self) -> None:
        self.current = None


class _ClientSocket:
    """Auth-client socket surface backed by the node transport + orchestrator."""

    def __init__(
        self, transport: WaNodeTransport, orchestrator: WaNodeOrchestrator
    ) -> None:
        self._transport = transport
        self._orchestrator = orchestrator

    async def send_node(self, node: BinaryNode) -> None:
        await self._transport.send_node(node)

    async def query(
        self, node: BinaryNode, timeout_ms: float | None = None
    ) -> BinaryNode:
        return await self._orchestrator.query(node, timeout_ms or 15_000)


async def _wait_for_515(stream_errors: list[BinaryNode]) -> None:
    while True:
        for node in stream_errors:
            if node.attrs.get("code") == "515":
                return
        await asyncio.sleep(0.2)


async def test_qr_pairing_settles_credentials_and_observes_515(
    tmp_path: Path,
) -> None:
    auth_store = _MemoryAuthStore()
    material_path = tmp_path / "pairing-material.json"
    paired = asyncio.Event()
    qr_seen = asyncio.Event()
    stream_errors: list[BinaryNode] = []
    comms_state = {"connected": False}
    client_holder: dict[str, WaAuthClient | None] = {"client": None}

    def on_qr(qr: str, ttl_ms: float) -> None:
        assert qr and ttl_ms > 0
        client = client_holder["client"]
        assert client is not None
        current = client.get_current_credentials()
        assert current is not None
        # pair-device rotated the ADV secret; publish the fresh material so
        # the driver's pair-success HMAC verifies.
        _write_material(
            material_path,
            bytes(current.adv_secret_key),
            bytes(current.registration_info.identity_key_pair.pub_key),
            True,
        )
        qr_seen.set()

    def on_paired(credentials: WaAuthCredentials) -> None:
        assert credentials.me_jid == DEVICE_JID
        paired.set()

    transport = WaNodeTransport(create_noop_logger())
    orchestrator = WaNodeOrchestrator(
        logger=create_noop_logger(), send_node=transport.send_node
    )
    socket = _ClientSocket(transport, orchestrator)
    client = WaAuthClient(
        WaAuthClientOptions(device_browser="Chrome", device_os_display_name="Windows"),
        WaAuthClientDeps(
            logger=create_noop_logger(),
            auth_store=auth_store,
            signal_store=WaSignalMemoryStore(),
            pre_key_store=WaPreKeyMemoryStore(),
            socket=socket,
            is_connected=lambda: comms_state["connected"],
            callbacks=WaAuthClientCallbacks(on_qr=on_qr, on_paired=on_paired),
        ),
    )
    client_holder["client"] = client
    await client.load_or_create_credentials()
    initial = client.get_current_credentials()
    assert initial is not None
    _write_material(
        material_path,
        bytes(initial.adv_secret_key),
        bytes(initial.registration_info.identity_key_pair.pub_key),
        False,
    )

    ready_path = tmp_path / "ready.json"
    log_file = (tmp_path / "server.log").open("wb")
    proc = subprocess.Popen(
        ["npx", "--yes", "tsx", str(_RUNNER), str(ready_path)],
        cwd=_ORACLE / "packages" / "fake-server",
        stdout=log_file,
        stderr=subprocess.STDOUT,
        env={
            **os.environ,
            "ZAPO_ORACLE": str(_ORACLE),
            "ZAPO_PAIRING_MATERIAL": str(material_path),
            "ZAPO_PAIRING_OPTIONS": json.dumps(
                {
                    "deviceJid": DEVICE_JID,
                    "deviceLid": DEVICE_LID,
                    "platform": DEVICE_PLATFORM,
                }
            ),
        },
    )
    try:
        info = _read_server_info(ready_path, proc)
        comms_config = await client.build_comms_config(
            WaAuthSocketOptions(urls=[str(info["url"])]),
            {
                "noiseTrustedRootCa": WaNoiseRootCa(
                    public_key=hex_to_bytes(str(info["rootCaPublicKeyHex"])),
                    serial=int(info["serial"]),
                )
            },
        )
        comms = WaComms(comms_config, create_noop_logger())

        async def handle_stanza(frame: bytes) -> None:
            async def route(node: BinaryNode) -> None:
                if node.tag == "stream:error":
                    stream_errors.append(node)
                    return
                if node.tag == "iq" and node.attrs.get("type") == "set":
                    if await client.handle_incoming_iq_set(node):
                        return
                elif node.tag == "notification":
                    if await client.handle_link_code_notification(node):
                        return
                    if await client.handle_companion_reg_refresh_notification(node):
                        return
                await orchestrator.handle_incoming_node(node)

            await transport.dispatch_incoming_frame(frame, route)

        transport.bind_comms(comms)
        comms.start_comms(handle_stanza)
        await comms.wait_for_connection(60_000)
        comms_state["connected"] = True
        comms.start_handling_requests()
        try:
            await asyncio.wait_for(qr_seen.wait(), 60)
            await asyncio.wait_for(paired.wait(), 60)
            credentials = client.get_current_credentials()
            assert credentials is not None
            assert credentials.me_jid == DEVICE_JID
            assert credentials.me_lid == DEVICE_LID
            assert credentials.platform == DEVICE_PLATFORM
            assert client.get_state(True).registered is True

            await asyncio.wait_for(_wait_for_515(stream_errors), 60)
        finally:
            await comms.stop_comms()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
        log_file.close()
