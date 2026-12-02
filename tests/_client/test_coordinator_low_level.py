"""Low-level coordinator tests (no direct oracle file; covers send/query/registry)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from zapy._client.connection.receipt_queue import WaReceiptQueue
from zapy._client.coordinators.low_level import create_low_level_coordinator
from zapy._infra.log import create_noop_logger
from zapy._transport.types import BinaryNode


class FakeOrchestrator:
    def __init__(self) -> None:
        self.sent: list[BinaryNode] = []
        self.fail_with: Exception | None = None
        self.last_timeout: float | None = None

    async def send_node(self, node: BinaryNode) -> None:
        if self.fail_with is not None:
            raise self.fail_with
        self.sent.append(node)

    async def query(
        self, node: BinaryNode, timeout_ms: float, use_system_id: bool = False
    ) -> BinaryNode:
        self.last_timeout = timeout_ms
        return BinaryNode(tag="iq", attrs={"type": "result"})


class FakeIncoming:
    def __init__(self) -> None:
        self.handlers: list[object] = []
        self.filters: list[object] = []

    def register_incoming_handler(self, registration: object) -> Callable[[], None]:
        self.handlers.append(registration)

        def _unregister() -> None:
            self.handlers.remove(registration)

        return _unregister

    def unregister_incoming_handler(self, registration: object) -> bool:
        if registration in self.handlers:
            self.handlers.remove(registration)
            return True
        return False

    def register_incoming_stanza_filter(self, filter: object) -> Callable[[], None]:
        self.filters.append(filter)

        def _unregister() -> None:
            self.filters.remove(filter)

        return _unregister


def _harness() -> dict[str, Any]:
    orchestrator = FakeOrchestrator()
    incoming = FakeIncoming()
    connected = {"value": True}
    coordinator = create_low_level_coordinator(
        logger=create_noop_logger(),
        node_orchestrator=orchestrator,
        incoming_node=incoming,
        receipt_queue=WaReceiptQueue(),
        is_connected=lambda: connected["value"],
    )
    return {
        "coordinator": coordinator,
        "orchestrator": orchestrator,
        "incoming": incoming,
        "connected": connected,
    }


async def test_low_level_send_node_forwards_to_orchestrator() -> None:
    env = _harness()
    node = BinaryNode(tag="presence", attrs={})
    await env["coordinator"].send_node(node)
    assert env["orchestrator"].sent == [node]


async def test_low_level_send_node_queues_dangling_receipt() -> None:
    env = _harness()
    env["orchestrator"].fail_with = ValueError("socket closed (1006)")
    node = BinaryNode(tag="receipt", attrs={"id": "r1", "to": "a@s.whatsapp.net"})
    await env["coordinator"].send_node(node)
    assert env["orchestrator"].sent == []


async def test_low_level_send_node_rethrows_non_receipt_errors() -> None:
    env = _harness()
    env["orchestrator"].fail_with = ValueError("socket closed (1006)")
    node = BinaryNode(tag="message", attrs={})
    try:
        await env["coordinator"].send_node(node)
    except ValueError as error:
        assert "socket closed" in str(error)
    else:
        raise AssertionError("expected ValueError")


async def test_low_level_query_returns_result_with_default_timeout() -> None:
    env = _harness()
    node = BinaryNode(tag="iq", attrs={"id": "1"})
    result = await env["coordinator"].query(node)
    assert result.attrs["type"] == "result"
    assert env["orchestrator"].last_timeout == 15_000


async def test_low_level_query_throws_when_disconnected() -> None:
    env = _harness()
    env["connected"]["value"] = False
    try:
        await env["coordinator"].query(BinaryNode(tag="iq", attrs={}))
    except ValueError as error:
        assert str(error) == "client is not connected"
    else:
        raise AssertionError("expected ValueError")


async def test_low_level_handler_registration_delegates() -> None:
    env = _harness()
    registration = {"tag": "message"}
    unregister = env["coordinator"].register_incoming_handler(registration)
    assert env["incoming"].handlers == [registration]
    unregister()
    assert env["incoming"].handlers == []
    assert env["coordinator"].unregister_incoming_handler(registration) is False


async def test_low_level_filter_registration_delegates() -> None:
    env = _harness()
    marker = {"filter": True}
    unregister = env["coordinator"].register_incoming_stanza_filter(marker)
    assert env["incoming"].filters == [marker]
    unregister()
    assert env["incoming"].filters == []
