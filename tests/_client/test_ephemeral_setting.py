"""Port of ``persistence/__tests__/ephemeral-setting.test.ts``."""

from __future__ import annotations

import asyncio
import time
from typing import Any

from zapy._client.persistence.ephemeral_setting import (
    WaEphemeralObserverOptions,
    WaPersistIncomingEphemeralSettingOptions,
    create_ephemeral_observer,
    persist_incoming_ephemeral_setting,
)
from zapy._infra.log import create_noop_logger
from zapy._message.primitives.incoming import (
    WaIncomingMessageEvent,
    WaIncomingMessageKey,
)
from zapy._store.contracts.chat_metadata import WaChatMetadataSnapshot
from zapy._store.memory.chat_metadata import WaChatMetadataMemoryStore
from zapy._transport.types import BinaryNode

CHAT_JID = "5511999999999@s.whatsapp.net"
GROUP_JID = "120363000000000000@g.us"


class _ThreadCapture:
    def __init__(self) -> None:
        self.threads: list[Any] = []

    def persist_thread(self, record: Any) -> None:
        self.threads.append(record)


def _base_event(**overrides: Any) -> WaIncomingMessageEvent:
    key_overrides: dict[str, Any] = overrides.pop("key_overrides", {})
    key_fields: dict[str, Any] = {
        "remote_jid": CHAT_JID,
        "id": "msg-1",
        "from_me": False,
        "is_group": False,
        "is_broadcast": False,
        "is_newsletter": False,
        "sender_device": 0,
    }
    key_fields.update(key_overrides)
    fields: dict[str, Any] = {
        "raw_node": BinaryNode(tag="message", attrs={}),
        "key": WaIncomingMessageKey(**key_fields),
        "timestamp_seconds": 1_784_900_697,
    }
    fields.update(overrides)
    return WaIncomingMessageEvent(**fields)


def _persist(
    event: WaIncomingMessageEvent,
    protocol_message: dict[str, Any],
    capture: _ThreadCapture,
) -> None:
    persist_incoming_ephemeral_setting(
        WaPersistIncomingEphemeralSettingOptions(
            logger=create_noop_logger(),
            write_behind=capture,
            event=event,
            protocol_message=protocol_message,
            chat_metadata_store=WaChatMetadataMemoryStore(60_000),
        )
    )


def test_ephemeral_setting_persist_enables_one_to_one_thread() -> None:
    capture = _ThreadCapture()
    _persist(
        _base_event(),
        {"ephemeralExpiration": 86_400},
        capture,
    )

    assert len(capture.threads) == 1
    assert capture.threads[0].jid == CHAT_JID
    assert capture.threads[0].ephemeral_expiration == 86_400
    assert capture.threads[0].ephemeral_setting_timestamp == 1_784_900_697


def test_ephemeral_setting_persist_prefers_protocol_timestamp() -> None:
    capture = _ThreadCapture()
    _persist(
        _base_event(timestamp_seconds=1_700_000_000),
        {
            "ephemeralExpiration": 604_800,
            "ephemeralSettingTimestamp": 1_751_808_692,
        },
        capture,
    )

    assert capture.threads[0].ephemeral_expiration == 604_800
    assert capture.threads[0].ephemeral_setting_timestamp == 1_751_808_692


def test_ephemeral_setting_persist_disables_thread_with_expiration_zero() -> None:
    capture = _ThreadCapture()
    _persist(
        _base_event(timestamp_seconds=1_784_900_714),
        {"ephemeralExpiration": 0},
        capture,
    )

    assert capture.threads[0].ephemeral_expiration == 0
    assert capture.threads[0].ephemeral_setting_timestamp == 1_784_900_714


def test_ephemeral_setting_persist_normalizes_millisecond_timestamp() -> None:
    capture = _ThreadCapture()
    _persist(
        _base_event(),
        {
            "ephemeralExpiration": 86_400,
            "ephemeralSettingTimestamp": 1_751_808_692_000,
        },
        capture,
    )

    assert capture.threads[0].ephemeral_setting_timestamp == 1_751_808_692


def test_ephemeral_setting_persist_skips_group_chats() -> None:
    capture = _ThreadCapture()
    _persist(
        _base_event(key_overrides={"remote_jid": GROUP_JID, "is_group": True}),
        {"ephemeralExpiration": 86_400},
        capture,
    )

    assert capture.threads == []


class _ObservedStore:
    """Counting wrapper around the memory store (mirrors the TS harness)."""

    def __init__(self, ttl_ms: int = 60_000, read_latency_ms: float = 0) -> None:
        self.inner = WaChatMetadataMemoryStore(ttl_ms)
        self.ttl_ms = ttl_ms
        self.read_latency_ms = read_latency_ms
        self.reads = 0
        self.writes = 0
        self.clock_ahead_ms = 0

    async def get_chat_metadata(
        self, chat_jid: str, now_ms: float | None = None
    ) -> WaChatMetadataSnapshot | None:
        self.reads += 1
        if self.read_latency_ms:
            await asyncio.sleep(self.read_latency_ms / 1000.0)
        now = time.time() * 1000 if now_ms is None else now_ms
        return await self.inner.get_chat_metadata(chat_jid, now + self.clock_ahead_ms)

    async def upsert_chat_metadata(self, snapshot: WaChatMetadataSnapshot) -> None:
        self.writes += 1
        await self.inner.upsert_chat_metadata(
            WaChatMetadataSnapshot(
                chat_jid=snapshot.chat_jid,
                updated_at_ms=snapshot.updated_at_ms + self.clock_ahead_ms,
                ephemeral_expiration=snapshot.ephemeral_expiration,
                ephemeral_setting_timestamp=snapshot.ephemeral_setting_timestamp,
            )
        )

    def advance_clock(self, ahead_ms: int) -> None:
        self.clock_ahead_ms += ahead_ms

    async def peek(self, chat_jid: str) -> WaChatMetadataSnapshot | None:
        return await self.inner.get_chat_metadata(
            chat_jid, time.time() * 1000 + self.clock_ahead_ms
        )

    async def destroy(self) -> None:
        await self.inner.destroy()


def _ephemeral_event(
    expiration_seconds: int | None,
    setting_timestamp: int | None,
    key_overrides: dict[str, Any] | None = None,
) -> WaIncomingMessageEvent:
    context: dict[str, Any] = {}
    if expiration_seconds is not None:
        context["expiration"] = expiration_seconds
    if setting_timestamp is not None:
        context["ephemeralSettingTimestamp"] = setting_timestamp
    fields: dict[str, Any] = {
        "message": {"extendedTextMessage": {"text": "oi", "contextInfo": context}}
    }
    if expiration_seconds is not None:
        fields["expiration_seconds"] = expiration_seconds
    if key_overrides is not None:
        fields["key_overrides"] = key_overrides
    return _base_event(**fields)


async def _wait_for(predicate: Any, message: str, timeout_ms: int = 5_000) -> None:
    deadline = time.time() + timeout_ms / 1000.0
    while not predicate():
        if time.time() > deadline:
            raise AssertionError(message)
        await asyncio.sleep(0.001)


async def test_ephemeral_observer_caches_advertised_setting() -> None:
    store = _ObservedStore()
    observe = create_ephemeral_observer(
        WaEphemeralObserverOptions(
            logger=create_noop_logger(),
            chat_metadata_store=store,  # type: ignore[arg-type]
        )
    )

    observe(_ephemeral_event(86_400, 1_751_808_692))
    await _wait_for(lambda: store.writes == 1, "observer never cached the setting")

    cached = await store.peek(CHAT_JID)
    assert cached is not None
    assert cached.ephemeral_expiration == 86_400
    assert cached.ephemeral_setting_timestamp == 1_751_808_692
    await store.destroy()


async def test_ephemeral_observer_skips_repeat_of_cached_value() -> None:
    store = _ObservedStore()
    observe = create_ephemeral_observer(
        WaEphemeralObserverOptions(
            logger=create_noop_logger(),
            chat_metadata_store=store,  # type: ignore[arg-type]
        )
    )

    observe(_ephemeral_event(86_400, 1_751_808_692))
    await _wait_for(lambda: store.writes == 1, "observer never cached the setting")

    for expected_reads in (2, 3):
        observe(_ephemeral_event(86_400, 1_751_808_692))
        await _wait_for(
            lambda: store.reads == expected_reads,
            "observer never re-read the cached setting",
        )
        assert store.writes == 1

    observe(_ephemeral_event(86_400, 1_800_000_000))
    await _wait_for(lambda: store.writes == 2, "a changed setting must be written")
    await store.destroy()


async def test_ephemeral_observer_rewrites_after_cache_expiry() -> None:
    store = _ObservedStore(ttl_ms=60_000)
    observe = create_ephemeral_observer(
        WaEphemeralObserverOptions(
            logger=create_noop_logger(),
            chat_metadata_store=store,  # type: ignore[arg-type]
        )
    )

    observe(_ephemeral_event(86_400, 1_751_808_692))
    await _wait_for(lambda: store.writes == 1, "observer never cached the setting")

    store.advance_clock(60_001)
    assert await store.peek(CHAT_JID) is None

    observe(_ephemeral_event(86_400, 1_751_808_692))
    await _wait_for(lambda: store.writes == 2, "an expired entry must be repopulated")
    assert await store.peek(CHAT_JID) is not None
    await store.destroy()


async def test_ephemeral_observer_ignores_groups_and_non_ephemeral_chats() -> None:
    store = _ObservedStore()
    observe = create_ephemeral_observer(
        WaEphemeralObserverOptions(
            logger=create_noop_logger(),
            chat_metadata_store=store,  # type: ignore[arg-type]
        )
    )

    observe(_ephemeral_event(None, 1_751_808_692))
    observe(
        _ephemeral_event(
            86_400,
            1_751_808_692,
            {"remote_jid": GROUP_JID, "is_group": True},
        )
    )

    assert store.reads == 0
    assert store.writes == 0
    assert await store.peek(CHAT_JID) is None
    assert await store.peek(GROUP_JID) is None
    await store.destroy()


async def test_ephemeral_observer_collapses_concurrent_burst() -> None:
    store = _ObservedStore(read_latency_ms=5)
    observe = create_ephemeral_observer(
        WaEphemeralObserverOptions(
            logger=create_noop_logger(),
            chat_metadata_store=store,  # type: ignore[arg-type]
        )
    )

    for _ in range(5):
        observe(_ephemeral_event(86_400, 1_751_808_692))
    await _wait_for(lambda: store.writes == 1, "the burst never reached the store")

    assert store.reads == 1
    assert store.writes == 1
    await store.destroy()
