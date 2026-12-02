"""Port of the flow parts of ``pairing.test.ts`` (pair-success + link code).

The pairing-crypto unit cases live in ``test_pairing_code_crypto.py`` and the
QR cases in ``test_qr_flow.py``.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from zapy._auth.pairing.companion_host import (
    build_signed_companion_identity,
    prepare_primary_hello,
)
from zapy._auth.pairing.flow import (
    WaPairingFlow,
    WaPairingDeviceInfo,
    WaPairingFlowCallbacks,
    WaPairingFlowOptions,
)
from zapy._auth.pairing.qr_flow import WaQrFlow
from zapy._auth.types import WaAuthCredentials
from zapy._crypto.core.random import random_bytes
from zapy._crypto.curves.types import SignalKeyPair
from zapy._crypto.curves.x25519 import X25519
from zapy._infra.log import Logger, create_noop_logger
from zapy._signal.types import RegistrationInfo, SignedPreKeyRecord
from zapy._transport.types import BinaryNode

PRIMARY_JID = "5511999999999@s.whatsapp.net"


def _pair(a: int, b: int) -> SignalKeyPair:
    return SignalKeyPair(pub_key=bytes([a]) * 32, priv_key=bytes([b]) * 32)


class _FakeAuth:
    def __init__(self, current: WaAuthCredentials) -> None:
        self.current = current

    def get_credentials(self) -> WaAuthCredentials | None:
        return self.current

    async def update_credentials(self, credentials: WaAuthCredentials) -> None:
        self.current = credentials


class _RecordingSocket:
    def __init__(self) -> None:
        self.sent: list[BinaryNode] = []

    async def send_node(self, node: BinaryNode) -> None:
        self.sent.append(node)

    async def query(self, node: BinaryNode, timeout_ms: float) -> BinaryNode:
        return BinaryNode(tag="iq", attrs={"type": "result"}, content=None)


def _real_qr_flow(auth: _FakeAuth) -> WaQrFlow:
    return WaQrFlow(
        logger=create_noop_logger(),
        get_credentials=auth.get_credentials,
        get_device_platform=lambda: "3",
        emit_qr=lambda qr, ttl_ms: None,
    )


def _flow_options(
    auth: _FakeAuth,
    socket: Any,
    callbacks: WaPairingFlowCallbacks | None = None,
    logger: Logger | None = None,
) -> WaPairingFlowOptions:
    return WaPairingFlowOptions(
        auth=auth,
        socket=socket,
        logger=logger or create_noop_logger(),
        qr_flow=_real_qr_flow(auth),
        device=WaPairingDeviceInfo(
            browser="firefox", os_display_name="Windows", platform="3"
        ),
        callbacks=callbacks or WaPairingFlowCallbacks(),
    )


async def _setup_pair_success(
    logger: Logger | None = None,
) -> dict[str, Any]:
    companion_identity = X25519.generate_key_pair()
    primary_identity = X25519.generate_key_pair()
    credentials = WaAuthCredentials(
        noise_key_pair=X25519.generate_key_pair(),
        registration_info=RegistrationInfo(
            registration_id=42, identity_key_pair=companion_identity
        ),
        signed_pre_key=SignedPreKeyRecord(
            key_id=1,
            key_pair=X25519.generate_key_pair(),
            signature=bytes(64),
            uploaded=False,
        ),
        adv_secret_key=random_bytes(32),
    )
    auth = _FakeAuth(credentials)
    socket = _RecordingSocket()
    flow = WaPairingFlow(_flow_options(auth, socket, logger=logger))

    signed = await build_signed_companion_identity(
        account_identity_key_pair=primary_identity,
        companion_identity_public_key=companion_identity.pub_key,
        adv_secret_key=bytes(credentials.adv_secret_key),
        raw_id=12345,
        key_index=3,
        timestamp_seconds=1_700_000_000,
        valid_indexes=[0, 3],
    )

    def build_iq(identity_bytes: bytes) -> BinaryNode:
        return BinaryNode(
            tag="iq",
            attrs={"id": "pair-1", "from": "s.whatsapp.net", "type": "set"},
            content=[
                BinaryNode(
                    tag="pair-success",
                    attrs={},
                    content=[
                        BinaryNode(
                            tag="device-identity", attrs={}, content=identity_bytes
                        ),
                        BinaryNode(
                            tag="device",
                            attrs={"jid": PRIMARY_JID, "lid": "111222333@lid"},
                            content=None,
                        ),
                        BinaryNode(
                            tag="platform", attrs={"name": "android"}, content=None
                        ),
                    ],
                )
            ],
        )

    return {
        "flow": flow,
        "socket": socket,
        "device_identity_bytes": signed.device_identity_bytes,
        "build_iq": build_iq,
        "auth": auth,
    }


async def test_pair_success_settles_credentials_and_answers_result() -> None:
    ctx = await _setup_pair_success()
    flow: WaPairingFlow = ctx["flow"]

    assert (
        await flow.handle_incoming_iq_set(ctx["build_iq"](ctx["device_identity_bytes"]))
        is True
    )

    socket: _RecordingSocket = ctx["socket"]
    response = socket.sent[-1]
    assert response.attrs["type"] == "result"
    assert isinstance(response.content, list)
    sign = response.content[0]
    assert sign.tag == "pair-device-sign"
    assert isinstance(sign.content, list)
    identity = sign.content[0]
    assert identity.tag == "device-identity"
    assert identity.attrs["key-index"] == "3"

    credentials: WaAuthCredentials = ctx["auth"].current
    assert credentials.me_jid == PRIMARY_JID
    assert credentials.me_lid == "111222333@lid"
    assert credentials.platform == "android"
    assert credentials.login_counter == 0


class _RecordingLogger:
    """Logger that records debug/warn messages for assertions."""

    def __init__(self, base: Logger) -> None:
        self._base = base
        self.debug_records: list[tuple[str, dict[str, Any] | None]] = []
        self.warnings: list[str] = []

    @property
    def level(self) -> str:
        return self._base.level

    def trace(self, message: str, context: dict[str, Any] | None = None) -> None:
        self._base.trace(message, context)

    def debug(self, message: str, context: dict[str, Any] | None = None) -> None:
        self.debug_records.append((message, context))

    def info(self, message: str, context: dict[str, Any] | None = None) -> None:
        self._base.info(message, context)

    def warn(self, message: str, context: dict[str, Any] | None = None) -> None:
        self.warnings.append(message)

    def error(self, message: str, context: dict[str, Any] | None = None) -> None:
        self._base.error(message, context)

    def child(self, bindings: dict[str, object], level: str | None = None) -> Logger:
        return self._base.child(bindings, level)


async def test_pair_success_logs_account_and_device_types() -> None:
    logger = _RecordingLogger(create_noop_logger())
    ctx = await _setup_pair_success(logger)

    await ctx["flow"].handle_incoming_iq_set(
        ctx["build_iq"](ctx["device_identity_bytes"])
    )

    matches = [
        context
        for message, context in logger.debug_records
        if message == "pair-success adv identity"
    ]
    assert len(matches) == 1
    assert matches[0] == {
        "envelopeAccountType": None,
        "accountType": None,
        "deviceType": None,
        "keyIndex": 3,
    }


async def test_pair_success_answers_not_authorized_on_hmac_mismatch() -> None:
    ctx = await _setup_pair_success()
    tampered = bytearray(ctx["device_identity_bytes"])
    tampered[-1] ^= 0xFF

    with pytest.raises(ValueError, match="HMAC validation failed"):
        await ctx["flow"].handle_incoming_iq_set(ctx["build_iq"](bytes(tampered)))

    socket: _RecordingSocket = ctx["socket"]
    response = socket.sent[-1]
    assert response.attrs["type"] == "error"
    assert isinstance(response.content, list)
    assert response.content[0].tag == "error"
    assert response.content[0].attrs["text"] == "not-authorized"
    assert ctx["auth"].current.me_jid is None


async def test_pair_success_ignored_once_session_registered() -> None:
    ctx = await _setup_pair_success()
    flow: WaPairingFlow = ctx["flow"]
    socket: _RecordingSocket = ctx["socket"]
    await flow.handle_incoming_iq_set(ctx["build_iq"](ctx["device_identity_bytes"]))
    after_first = len(socket.sent)

    await flow.handle_incoming_iq_set(ctx["build_iq"](ctx["device_identity_bytes"]))
    assert len(socket.sent) == after_first


async def test_pair_success_rejects_oversized_device_identity() -> None:
    ctx = await _setup_pair_success()
    with pytest.raises(ValueError, match=r"device-identity must be 1-500 bytes"):
        await ctx["flow"].handle_incoming_iq_set(ctx["build_iq"](bytes(501)))


class _LinkCodeSocket:
    """Fake socket answering companion_hello with incrementing refs."""

    def __init__(self, before_hello_reply: Any = None) -> None:
        self.hellos: list[BinaryNode] = []
        self.finishes: list[BinaryNode] = []
        self.before_hello_reply = before_hello_reply

    async def send_node(self, node: BinaryNode) -> None:
        pass

    async def query(self, node: BinaryNode, timeout_ms: float) -> BinaryNode:
        assert isinstance(node.content, list)
        reg = node.content[0]
        if reg.attrs.get("stage") != "companion_hello":
            self.finishes.append(node)
            return BinaryNode(tag="iq", attrs={"type": "result"}, content=None)
        self.hellos.append(node)
        if self.before_hello_reply is not None:
            await self.before_hello_reply(len(self.hellos))
        return BinaryNode(
            tag="iq",
            attrs={"type": "result"},
            content=[
                BinaryNode(
                    tag="link_code_companion_reg",
                    attrs={"stage": "companion_hello"},
                    content=[
                        BinaryNode(
                            tag="link_code_pairing_ref",
                            attrs={},
                            content=f"ref-{len(self.hellos)}",
                        )
                    ],
                )
            ],
        )


async def _setup_link_code(
    before_hello_reply: Any = None,
    on_refresh: Any = None,
    logger: Logger | None = None,
) -> dict[str, Any]:
    credentials = WaAuthCredentials(
        noise_key_pair=X25519.generate_key_pair(),
        registration_info=RegistrationInfo(
            registration_id=7, identity_key_pair=X25519.generate_key_pair()
        ),
        signed_pre_key=SignedPreKeyRecord(
            key_id=1,
            key_pair=X25519.generate_key_pair(),
            signature=bytes(64),
            uploaded=False,
        ),
        adv_secret_key=random_bytes(32),
    )
    primary_identity = X25519.generate_key_pair()
    auth = _FakeAuth(credentials)
    socket = _LinkCodeSocket(before_hello_reply)
    refreshes: list[bool] = []

    def emit_refresh(force_manual: bool) -> None:
        refreshes.append(force_manual)
        if on_refresh is not None:
            on_refresh()

    flow = WaPairingFlow(
        _flow_options(
            auth,
            socket,
            callbacks=WaPairingFlowCallbacks(on_pairing_refresh=emit_refresh),
            logger=logger,
        )
    )

    pair_device = BinaryNode(
        tag="iq",
        attrs={"id": "pd-1", "from": "s.whatsapp.net", "type": "set"},
        content=[
            BinaryNode(
                tag="pair-device",
                attrs={},
                content=[BinaryNode(tag="ref", attrs={}, content="qr-ref")],
            )
        ],
    )

    async def primary_hello(ref: str, code: str, hello: BinaryNode) -> BinaryNode:
        assert isinstance(hello.content, list)
        reg = hello.content[0]
        assert isinstance(reg.content, list)
        wrapped = reg.content[0].content
        assert isinstance(wrapped, bytes)
        prepared = await prepare_primary_hello(
            pairing_code=code, wrapped_companion_ephemeral_pub=wrapped
        )
        return BinaryNode(
            tag="notification",
            attrs={
                "id": "n-1",
                "from": "s.whatsapp.net",
                "type": "link_code_companion_reg",
            },
            content=[
                BinaryNode(
                    tag="link_code_companion_reg",
                    attrs={"stage": "primary_hello"},
                    content=[
                        BinaryNode(tag="link_code_pairing_ref", attrs={}, content=ref),
                        BinaryNode(
                            tag="link_code_pairing_wrapped_primary_ephemeral_pub",
                            attrs={},
                            content=prepared.wrapped_primary_ephemeral_pub,
                        ),
                        BinaryNode(
                            tag="primary_identity_pub",
                            attrs={},
                            content=primary_identity.pub_key,
                        ),
                    ],
                )
            ],
        )

    return {
        "flow": flow,
        "socket": socket,
        "refreshes": refreshes,
        "pair_device": pair_device,
        "primary_hello": primary_hello,
    }


async def _wait_until(check: Any) -> None:
    for _ in range(300):
        if check():
            break
        await asyncio.sleep(0.01)
    await asyncio.sleep(0)
    assert check(), "condition not reached in time"


async def test_pair_device_rearms_pending_code_on_new_connection() -> None:
    ctx = await _setup_link_code()
    flow: WaPairingFlow = ctx["flow"]
    socket: _LinkCodeSocket = ctx["socket"]
    await flow.handle_incoming_iq_set(ctx["pair_device"])
    assert len(socket.hellos) == 0

    code = await flow.request_pairing_code("5511999999999")
    await flow.handle_incoming_iq_set(ctx["pair_device"])
    await _wait_until(lambda: len(socket.hellos) == 2)

    def push_attr(hello: BinaryNode) -> str | None:
        assert isinstance(hello.content, list)
        return hello.content[0].attrs.get("should_show_push_notification")

    assert push_attr(socket.hellos[0]) == "true"
    assert push_attr(socket.hellos[1]) == "false"

    await flow.handle_link_code_notification(
        await ctx["primary_hello"]("ref-1", code, socket.hellos[0])
    )
    assert len(socket.finishes) == 0

    await flow.handle_link_code_notification(
        await ctx["primary_hello"]("ref-2", code, socket.hellos[1])
    )
    assert len(socket.finishes) == 1


async def test_failed_rearm_drops_code_and_requests_manual_refresh() -> None:
    async def before_hello_reply(index: int) -> None:
        if index > 1:
            raise ValueError("rate-overlimit")

    ctx = await _setup_link_code(before_hello_reply=before_hello_reply)
    flow: WaPairingFlow = ctx["flow"]
    await flow.request_pairing_code("5511999999999")
    await flow.handle_incoming_iq_set(ctx["pair_device"])
    await _wait_until(lambda: len(ctx["refreshes"]) == 1)

    assert ctx["refreshes"] == [True]
    assert flow.has_pairing_session() is False


async def test_stale_rearm_cannot_drop_newer_session() -> None:
    loop = asyncio.get_running_loop()
    fail_stale: asyncio.Future[None] = loop.create_future()
    release_latest: asyncio.Future[None] = loop.create_future()

    async def before_hello_reply(index: int) -> None:
        if index == 2:
            await fail_stale
        elif index == 3:
            await release_latest

    ctx = await _setup_link_code(before_hello_reply=before_hello_reply)
    flow: WaPairingFlow = ctx["flow"]
    socket: _LinkCodeSocket = ctx["socket"]
    code = await flow.request_pairing_code("5511999999999")
    await flow.handle_incoming_iq_set(ctx["pair_device"])
    await _wait_until(lambda: len(socket.hellos) == 2)
    await flow.handle_incoming_iq_set(ctx["pair_device"])
    await _wait_until(lambda: len(socket.hellos) == 3)

    fail_stale.set_exception(ValueError("companion hello timed out"))
    release_latest.set_result(None)
    await asyncio.sleep(0.02)

    assert ctx["refreshes"] == []
    await flow.handle_link_code_notification(
        await ctx["primary_hello"]("ref-3", code, socket.hellos[2])
    )
    assert len(socket.finishes) == 1


async def test_throwing_refresh_listener_still_warns() -> None:
    logger = _RecordingLogger(create_noop_logger())

    async def before_hello_reply(index: int) -> None:
        if index > 1:
            raise ValueError("rate-overlimit")

    def on_refresh() -> None:
        raise ValueError("listener failed")

    ctx = await _setup_link_code(
        before_hello_reply=before_hello_reply, on_refresh=on_refresh, logger=logger
    )
    flow: WaPairingFlow = ctx["flow"]
    await flow.request_pairing_code("5511999999999")
    await flow.handle_incoming_iq_set(ctx["pair_device"])

    await _wait_until(
        lambda: "pairing code re-registration failed unexpectedly" in logger.warnings
    )
