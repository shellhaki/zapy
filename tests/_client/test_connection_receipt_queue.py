"""Port of ``src/client/connection/__tests__/connection.test.ts`` (part 1).

Receipt-queue ordering/max-size plus the connection-manager media/skew
helpers. Pairing-restart timer flows live in
``test_connection_pair_restart.py``.
"""

from __future__ import annotations

import time
from typing import Any

from zapy._client.connection.manager import WaConnectionManager
from zapy._client.connection.receipt_queue import WaReceiptQueue
from zapy._infra.log import create_noop_logger
from zapy._transport.types import BinaryNode


def _receipt(id: str) -> BinaryNode:
    return BinaryNode(tag="receipt", attrs={"id": id})


def test_receipt_queue_enforces_max_size_and_drains_in_insertion_order() -> None:
    queue = WaReceiptQueue(max_size=2)
    queue.enqueue(_receipt("r1"))
    queue.enqueue(_receipt("r2"))
    queue.enqueue(_receipt("r3"))

    drained = queue.take()
    assert [node.attrs["id"] for node in drained] == ["r2", "r3"]
    assert queue.size() == 0
    assert (
        queue.should_queue(_receipt("r4"), ValueError("socket closed (1006)")) is True
    )
    assert (
        queue.should_queue(
            BinaryNode(tag="message", attrs={}), ValueError("socket closed")
        )
        is False
    )


def test_receipt_queue_ignores_enqueues_when_max_size_is_zero() -> None:
    queue = WaReceiptQueue(max_size=0)
    for index in range(70):
        queue.enqueue(_receipt(f"r{index}"))
    assert queue.size() == 0
    assert queue.take() == []


def test_receipt_queue_should_queue_matches_socket_closed_shapes() -> None:
    queue = WaReceiptQueue()
    assert (
        queue.should_queue(_receipt("a"), ValueError("comms is not connected")) is True
    )
    assert (
        queue.should_queue(_receipt("a"), ValueError("websocket is not connected"))
        is True
    )
    assert (
        queue.should_queue(_receipt("a"), ValueError("noise session socket closed"))
        is True
    )
    assert queue.should_queue(_receipt("a"), ValueError("boom")) is False


class _FakeAuth:
    async def load_or_create_credentials(self) -> Any:
        raise AssertionError("no credentials expected")

    async def clear_routing_info(self) -> Any:
        raise AssertionError("no routing info expected")

    def get_current_credentials(self) -> Any:
        return None

    async def build_comms_config(self, options: object, overrides: object) -> Any:
        raise AssertionError("no comms config expected")

    async def persist_server_static_key(self, key: bytes) -> None:
        raise AssertionError("no persist expected")

    async def clear_transient_state(self) -> None:
        return None


class _FakeKeepAlive:
    def start(self) -> None:
        return None

    def stop(self) -> None:
        return None


class _FakeOrchestrator:
    def clear_pending(self, error: Exception) -> None:
        return None


class _FakeTransport:
    def bind_comms(self, comms: object) -> None:
        return None


async def test_connection_manager_exposes_media_cache_and_clock_skew_helpers() -> None:
    cleared = 0

    async def _clear() -> None:
        nonlocal cleared
        cleared += 1

    manager = WaConnectionManager(
        logger=create_noop_logger(),
        options={},
        auth_client=_FakeAuth(),
        keep_alive=_FakeKeepAlive(),
        node_orchestrator=_FakeOrchestrator(),
        node_transport=_FakeTransport(),
        get_passive_tasks=lambda: None,
        clear_stored_credentials=_clear,
        on_post_pair_reconnected=lambda: None,
        create_comms=lambda config, logger: (_ for _ in ()).throw(
            AssertionError("no comms expected")
        ),
    )

    media_conn = {"auth": "a", "ttl": 60}
    manager.set_media_conn_cache(media_conn)
    assert manager.get_media_conn_cache() == media_conn

    manager.update_clock_skew_from_success(time.time() + 2.0)
    assert manager.get_clock_skew_ms() is not None
    assert manager.is_connected() is False

    manager.set_clock_skew_ms(1234.0, "test")
    assert manager.get_clock_skew_ms() == 1234.0
    manager.set_clock_skew_ms(float("nan"), "test")
    assert manager.get_clock_skew_ms() == 1234.0
    manager.set_clock_skew_ms(float("inf"), "test")
    assert manager.get_clock_skew_ms() == 1234.0
    manager.set_clock_skew_ms(-500.0, "test")
    assert manager.get_clock_skew_ms() == -500.0

    await manager.clear_stored_credentials()
    assert cleared == 1
