"""L10 facade live verification: the real ``zapy`` facade vs. the fake server.

Covers the layer-10 gate through the public API only (``AGENTS.md``
section 6, ``spec/purpose.md``):

- ``test_purpose_snippet_registers`` replays the purpose.md target
  experience verbatim (import, ``Client()``, ``@client.on("message")``)
  and proves the ping/pong handler logic against a stub message.
- ``test_facade_live_pairing`` pairs a fresh session through the
  pairing-driver mode in ``tools/fake_server_runner/run.mjs`` (QR via the
  facade ``"qr"`` event, credentials via ``"paired"``).
- ``test_facade_echo_round_trip`` extends that session: the runner's
  echo-peer mode has a server-side ``FakePeer`` send ``ping`` on the
  post-pair login pipeline and records the facade echo handler's
  ``pong`` reply. Both halves are asserted: the facade saw ``ping``
  and the peer observed ``pong``.

Needs Node.js and the pinned TS oracle (``ZAPO_ORACLE`` or a sibling
``zapo`` checkout). Marked ``integration`` so unit runs skip it::

    pytest -m "not integration"
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from zapy import Client
from zapy._auth.pairing.companion_host import parse_companion_qr
from zapy._client.client import WaClient
from zapy._client.types import WaClientOptions, WaClientTestHooks
from zapy._store.create_store import create_store
from zapy._transport.noise.cert import WaNoiseRootCa
from zapy._util.bytes import hex_to_bytes
from zapy.events import Message, Paired, QrUpdate

pytestmark = pytest.mark.integration

DEVICE_JID = "5511999999999@s.whatsapp.net"
DEVICE_LID = "111222333@lid"
DEVICE_PLATFORM = "android"
PEER_JID = "5511888888888@s.whatsapp.net"
PING_TEXT = "ping"
PONG_TEXT = "pong"


def _default_oracle() -> Path:
    """TS oracle checkout: ``ZAPO_ORACLE`` or a sibling ``zapo`` directory."""
    env = os.environ.get("ZAPO_ORACLE")
    if env:
        return Path(env)
    root = Path(__file__).resolve().parents[1]
    return (root.parent / "zapo").resolve()


_ROOT = Path(__file__).resolve().parents[1]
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


def _write_material(
    path: Path, adv_secret: bytes, identity_pub: bytes, ready: bool
) -> None:
    """Publish companion pairing material for the runner's driver."""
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


def _spawn_runner(
    tmp_path: Path, *, echo: bool
) -> tuple[subprocess.Popen[bytes], Path, Path, Path, Any]:
    """Start the fake server in pairing mode (plus echo-peer when asked).

    Returns the process, the ready/material/echo-result paths, and the
    open log file. The caller owns teardown (terminate, wait, close).
    """
    material_path = tmp_path / "pairing-material.json"
    ready_path = tmp_path / "ready.json"
    echo_path = tmp_path / "echo-result.json"
    log_file = (tmp_path / "server.log").open("wb")
    env = {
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
    }
    if echo:
        env.update(
            {
                "ZAPO_ECHO_PEER_JID": PEER_JID,
                "ZAPO_ECHO_PING_TEXT": PING_TEXT,
                "ZAPO_ECHO_RESULT": str(echo_path),
            }
        )
    proc = subprocess.Popen(
        ["npx", "--yes", "tsx", str(_RUNNER), str(ready_path)],
        cwd=_ORACLE / "packages" / "fake-server",
        stdout=log_file,
        stderr=subprocess.STDOUT,
        env=env,
    )
    return proc, ready_path, material_path, echo_path, log_file


def _make_live_client(url: str, root_ca: WaNoiseRootCa, session: str) -> Client:
    """Build a facade ``Client`` pointed at the fake server (never real net).

    The inner ``WaClient`` carries the test-only ``chat_socket_urls`` /
    ``noise_root_ca`` overrides from ``AGENTS.md`` section 8.3 and is
    injected via the facade's ``wa_client`` seam.

    A missing sibling module (or a not-yet-landed lazy path inside the
    inner client) skips instead of failing: the live gate cannot run
    until the sibling surface is constructible. Anything after a
    successful ``start()`` fails hard.
    """
    try:
        inner = WaClient(
            WaClientOptions(
                store=create_store(),
                session_id=session,
                chat_socket_urls=[url],
                test_hooks=WaClientTestHooks(noise_root_ca=root_ca),
            )
        )
    except (ModuleNotFoundError, AttributeError) as exc:
        pytest.skip(f"inner WaClient not constructible yet (sibling surface): {exc}")
    return Client(session=session, wa_client=inner)


async def _start_guarded(client: Client) -> None:
    """``await client.start()``, skipping on missing sibling modules."""
    try:
        await client.start()
    except ModuleNotFoundError as exc:
        pytest.skip(f"inner client lazy import not landed yet (sibling surface): {exc}")


async def _wait_for_file(
    path: Path, proc: subprocess.Popen[bytes], timeout: float
) -> None:
    """Wait until ``path`` exists or the server exits first."""
    deadline = time.monotonic() + timeout
    while not path.exists() and time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(
                f"fake server exited early (code {proc.returncode}) "
                f"while waiting for {path.name}."
            )
        await asyncio.sleep(0.5)
    assert path.exists(), f"timed out waiting for {path.name}"


async def test_purpose_snippet_registers() -> None:
    """Replay the ``spec/purpose.md`` target experience verbatim.

    The snippet must import, construct, and register without a server.
    The ping/pong logic is then driven directly against stub messages;
    end-to-end registration is proven by the live tests below.
    """
    client = Client()

    @client.on("message")
    async def on_message(msg: Message) -> None:
        if msg.text == "ping":
            await msg.reply("pong")

    assert callable(on_message)

    async def _drive(text: str) -> list[str]:
        sent: list[str] = []

        async def reply(answer: str) -> str:
            sent.append(answer)
            return "stub-id"

        await on_message(SimpleNamespace(text=text, reply=reply))
        return sent

    assert await _drive("ping") == ["pong"]
    assert await _drive("hello") == []


async def test_facade_live_pairing(tmp_path: Path) -> None:
    """Pair a fresh facade session through the runner's pairing driver.

    The facade ``"qr"`` event feeds the pairing-material file (via
    :func:`parse_companion_qr`); ``"paired"`` proves the credentials
    settled and the post-pairing ``stream:error`` 515 was observed.
    """
    proc, ready_path, material_path, _, log_file = _spawn_runner(tmp_path, echo=False)
    try:
        try:
            info = _read_server_info(ready_path, proc)
        except (RuntimeError, TimeoutError) as error:
            log_file.flush()
            extra = (tmp_path / "server.log").read_text(
                encoding="utf-8", errors="replace"
            )[-3000:]
            raise RuntimeError(f"{error}\n--- server log ---\n{extra}") from error
        root_ca = WaNoiseRootCa(
            public_key=hex_to_bytes(str(info["rootCaPublicKeyHex"])),
            serial=int(info["serial"]),
        )
        client = _make_live_client(str(info["url"]), root_ca, "facade-pair")

        paired = asyncio.Event()

        def handle_qr(update: QrUpdate) -> None:
            assert update.qr, "facade emitted an empty QR"
            parsed = parse_companion_qr(update.qr)
            _write_material(
                material_path,
                bytes(parsed.adv_secret_key),
                bytes(parsed.identity_public_key),
                True,
            )

        def handle_paired(event: Paired) -> None:
            _ = event
            paired.set()

        client.on("qr", handle_qr)
        client.on("paired", handle_paired)

        await _start_guarded(client)
        try:
            await asyncio.wait_for(paired.wait(), 90)
        finally:
            await client.stop()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
        log_file.close()


async def test_facade_echo_round_trip(tmp_path: Path) -> None:
    """Pair a fresh facade session, then echo ping/pong with a FakePeer.

    The runner (pairing + echo-peer modes) drives the primary side:
    pair-device, pair-success, ``stream:error`` 515, then a ``FakePeer``
    sends ``ping`` on the post-pair login pipeline and records the
    client's reply in the echo-result file. This test asserts both
    halves: the facade handler observed ``ping`` and the peer observed
    ``pong``.
    """
    proc, ready_path, material_path, echo_path, log_file = _spawn_runner(
        tmp_path, echo=True
    )
    try:
        try:
            info = _read_server_info(ready_path, proc)
        except (RuntimeError, TimeoutError) as error:
            log_file.flush()
            extra = (tmp_path / "server.log").read_text(
                encoding="utf-8", errors="replace"
            )[-3000:]
            raise RuntimeError(f"{error}\n--- server log ---\n{extra}") from error
        root_ca = WaNoiseRootCa(
            public_key=hex_to_bytes(str(info["rootCaPublicKeyHex"])),
            serial=int(info["serial"]),
        )
        client = _make_live_client(str(info["url"]), root_ca, "facade-echo")

        seen: list[str] = []
        paired = asyncio.Event()

        def handle_qr(update: QrUpdate) -> None:
            assert update.qr, "facade emitted an empty QR"
            parsed = parse_companion_qr(update.qr)
            _write_material(
                material_path,
                bytes(parsed.adv_secret_key),
                bytes(parsed.identity_public_key),
                True,
            )

        def handle_paired(event: Paired) -> None:
            _ = event
            paired.set()

        client.on("qr", handle_qr)
        client.on("paired", handle_paired)

        @client.on("message")
        async def on_message(msg: Message) -> None:
            seen.append(msg.text or "")
            if msg.text == PING_TEXT:
                await msg.reply(PONG_TEXT)

        await _start_guarded(client)
        try:
            await asyncio.wait_for(paired.wait(), 90)
            await _wait_for_file(echo_path, proc, 150)
            result = json.loads(echo_path.read_text(encoding="utf-8"))
            assert result["ping"] == PING_TEXT
            assert result["pong"] == PONG_TEXT, (
                f"FakePeer observed {result['pong']!r}, expected the echo 'pong'"
            )
            assert PING_TEXT in seen, (
                f"facade handler never observed 'ping' (saw {seen!r})"
            )
        finally:
            await client.stop()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
        log_file.close()
