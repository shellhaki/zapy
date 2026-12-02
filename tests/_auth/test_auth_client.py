"""Port of ``auth-client.test.ts``: credential lifecycle via ``WaAuthClient``."""

from __future__ import annotations

import pytest

from zapy._auth.auth_client import (
    WaAuthClient,
    WaAuthClientCallbacks,
    WaAuthClientDeps,
)
from zapy._auth.types import (
    WaAuthClientOptions,
    WaAuthCredentials,
    WaSuccessPersistAttributes,
)
from zapy._infra.log import create_noop_logger
from zapy._store.memory import WaPreKeyMemoryStore, WaSignalMemoryStore
from zapy._transport.types import BinaryNode


class _MemoryAuthStore:
    def __init__(self, current: WaAuthCredentials | None = None) -> None:
        self.current = current
        self.saves = 0

    async def load(self) -> WaAuthCredentials | None:
        return self.current

    async def save(self, credentials: WaAuthCredentials) -> None:
        self.current = credentials
        self.saves += 1

    async def clear(self) -> None:
        self.current = None


class _FakeSocket:
    def __init__(self) -> None:
        self.sent: list[BinaryNode] = []

    async def send_node(self, node: BinaryNode) -> None:
        self.sent.append(node)

    async def query(
        self, node: BinaryNode, timeout_ms: float | None = None
    ) -> BinaryNode:
        return BinaryNode(tag="iq", attrs={"type": "result"}, content=None)


def _make_client(
    auth: _MemoryAuthStore,
    socket: _FakeSocket,
    callbacks: WaAuthClientCallbacks | None = None,
) -> WaAuthClient:
    return WaAuthClient(
        WaAuthClientOptions(
            device_browser="Chrome",
            device_os_display_name="Windows",
        ),
        WaAuthClientDeps(
            logger=create_noop_logger(),
            auth_store=auth,
            signal_store=WaSignalMemoryStore(),
            pre_key_store=WaPreKeyMemoryStore(),
            socket=socket,
            callbacks=callbacks,
        ),
    )


async def test_auth_client_creates_persists_and_clears_credentials() -> None:
    auth = _MemoryAuthStore(None)
    socket = _FakeSocket()
    client = _make_client(auth, socket)

    created = await client.load_or_create_credentials()
    assert len(created.noise_key_pair.pub_key) > 0
    assert client.get_state(False).registered is False

    await client.persist_server_has_pre_keys(True)
    await client.persist_routing_info(bytes([1, 2, 3]))
    await client.persist_success_attributes(
        WaSuccessPersistAttributes(
            me_lid="123@lid", me_display_name="Tester", account_creation_ts=10
        )
    )

    persisted = client.get_current_credentials()
    assert persisted is not None
    assert persisted.server_has_pre_keys is True
    assert persisted.routing_info == bytes([1, 2, 3])
    assert persisted.me_lid == "123@lid"

    await client.clear_routing_info()
    cleared = client.get_current_credentials()
    assert cleared is not None
    assert cleared.routing_info is None

    await client.clear_stored_credentials()
    assert client.get_current_credentials() is None
    assert auth.current is None
    assert auth.saves >= 1


async def test_auth_client_acks_forced_passkey_without_signer() -> None:
    auth = _MemoryAuthStore(None)
    socket = _FakeSocket()
    state: dict[str, bool | None] = {"has_signer": None}

    def on_passkey_required(has_signer: bool) -> None:
        state["has_signer"] = has_signer

    client = _make_client(
        auth,
        socket,
        WaAuthClientCallbacks(on_passkey_required=on_passkey_required),
    )

    node = BinaryNode(
        tag="notification",
        attrs={
            "from": "s.whatsapp.net",
            "type": "passkey_prologue_request",
            "id": "1",
        },
        content=None,
    )
    assert await client.handle_link_code_notification(node) is True
    assert state["has_signer"] is False
    assert any(n.tag == "ack" for n in socket.sent)


async def test_auth_client_throws_when_credentials_missing() -> None:
    auth = _MemoryAuthStore(None)
    client = _make_client(auth, _FakeSocket())

    with pytest.raises(ValueError, match="credentials are not initialized"):
        await client.request_pairing_code("5511999999999")
