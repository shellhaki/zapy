"""Port of the message/thread/retry sections of
``src/store/memory/__tests__/memory-providers.test.ts``."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest

from zapy._store.memory.message import (
    WaMessageMemoryStore,
    WaMessageMemoryStoreOptions,
)
from zapy._store.memory.retry import WaRetryMemoryStore
from zapy._store.memory.thread import WaThreadMemoryStore, WaThreadMemoryStoreOptions


@dataclass
class StoredMessage:
    id: str
    thread_jid: str
    from_me: bool
    timestamp_ms: int | None = None


@dataclass
class StoredThread:
    jid: str
    unread_count: int | None = None


@dataclass
class StoredRetryOutboundMessage:
    message_id: str
    to_jid: str
    eligible_requester_device_jids: list[str] | None = None
    delivered_requester_device_jids: list[str] | None = None
    replay_mode: str = "plaintext"
    replay_payload: Any = None
    state: str = "pending"
    updated_at_ms: int = 0
    expires_at_ms: int = 0


async def test_message_store_enforces_limits_and_orders_by_thread() -> None:
    store = WaMessageMemoryStore(WaMessageMemoryStoreOptions(max_messages=2))
    await store.upsert(
        StoredMessage(id="m1", thread_jid="t1", from_me=True, timestamp_ms=10)
    )
    await store.upsert(
        StoredMessage(id="m2", thread_jid="t1", from_me=True, timestamp_ms=20)
    )
    await store.upsert(
        StoredMessage(id="m3", thread_jid="t1", from_me=True, timestamp_ms=30)
    )

    assert await store.get_by_id("m1") is None
    entries = await store.list_by_thread("t1", 2)
    assert [entry.id for entry in entries] == ["m3", "m2"]


async def test_thread_store_enforces_limits() -> None:
    store = WaThreadMemoryStore(WaThreadMemoryStoreOptions(max_threads=1))
    await store.upsert(StoredThread(jid="a", unread_count=1))
    await store.upsert(StoredThread(jid="b", unread_count=2))
    assert await store.get_by_jid("a") is None
    assert await store.get_by_jid("b") is not None


async def test_retry_store_tracks_delivery_and_expires() -> None:
    store = WaRetryMemoryStore(50)
    replay_payload = {
        "mode": "plaintext",
        "to": "to",
        "type": "text",
        "plaintext": bytes([1]),
    }
    await store.upsert_outbound_message(
        StoredRetryOutboundMessage(
            message_id="id-1",
            to_jid="to",
            eligible_requester_device_jids=["5511@s.whatsapp.net"],
            replay_mode="plaintext",
            replay_payload=replay_payload,
            state="pending",
            updated_at_ms=1,
            expires_at_ms=5,
        )
    )
    await store.mark_outbound_requester_delivered("id-1", "5511@s.whatsapp.net", 2, 5)
    tracked = await store.get_outbound_message("id-1")
    assert tracked is not None
    assert tracked.delivered_requester_device_jids == ["5511@s.whatsapp.net"]
    assert tracked.replay_payload == replay_payload
    assert store.supports_raw_replay_payload() is True
    assert await store.get_outbound_requester_status("id-1", "5511@s.whatsapp.net") == {
        "eligible": True,
        "delivered": True,
    }
    assert await store.get_outbound_requester_status("id-1", "5522@s.whatsapp.net") == {
        "eligible": False,
        "delivered": False,
    }
    count = await store.increment_inbound_counter("id-1", "requester", 0, 5)
    assert count == 1
    assert await store.cleanup_expired(10) == 2
    await store.destroy()


async def test_retry_store_rejects_non_positive_finite_ttl() -> None:
    for ttl_ms in (0, -1, float("inf"), float("nan")):
        with pytest.raises(
            ValueError, match="retry ttlMs must be a positive finite number"
        ):
            WaRetryMemoryStore(ttl_ms)
