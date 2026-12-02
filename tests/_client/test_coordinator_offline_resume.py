"""Port of ``offline-resume-coordinator.test.ts``.

Timer-driven cases run against short injected timeouts (the module accepts
them as test hooks); the debounce assertions use the real 100ms default.
"""

from __future__ import annotations

import asyncio

from zapy._client.coordinators.offline_resume import (
    WaOfflineResumeCoordinator,
    WaOfflineResumeEvent,
)
from zapy._infra.log import create_noop_logger
from zapy._transport.node.builders.offline import build_offline_batch_node
from zapy._transport.types import BinaryNode


class Harness:
    def __init__(
        self, stanza_timeout_s: float = 60.0, batch_debounce_s: float = 0.1
    ) -> None:
        self.sent: list[BinaryNode] = []
        self.events: list[WaOfflineResumeEvent] = []
        harness = self

        class _Runtime:
            async def send_node(self, node: BinaryNode) -> None:
                await harness._send(node)

            def emit_offline_resume(self, event: WaOfflineResumeEvent) -> None:
                harness.events.append(event)

        self.coordinator = WaOfflineResumeCoordinator(
            logger=create_noop_logger(),
            runtime=_Runtime(),
            stanza_timeout_s=stanza_timeout_s,
            batch_debounce_s=batch_debounce_s,
        )

    async def _send(self, node: BinaryNode) -> None:
        self.sent.append(node)


async def _flush() -> None:
    for _ in range(10):
        await asyncio.sleep(0)


async def test_offline_preview_emits_event_and_requests_first_batch() -> None:
    harness = Harness(stanza_timeout_s=5.0)
    harness.coordinator.handle_offline_preview(3)
    await _flush()

    assert harness.coordinator.is_resuming is True
    assert harness.events == [
        WaOfflineResumeEvent(
            status="resuming",
            total_stanzas=3,
            remaining_stanzas=3,
            forced=False,
        )
    ]
    assert harness.sent == [build_offline_batch_node(200)]
    harness.coordinator.reset()


async def test_offline_force_completes_on_stanza_timeout() -> None:
    harness = Harness(stanza_timeout_s=0.05)
    harness.coordinator.handle_offline_preview(2)
    harness.coordinator.track_offline_stanza()
    await asyncio.sleep(0.15)
    await _flush()

    assert harness.coordinator.is_complete is True
    assert harness.events[1] == WaOfflineResumeEvent(
        status="complete",
        total_stanzas=2,
        remaining_stanzas=1,
        forced=True,
    )
    harness.coordinator.reset()


async def test_offline_completes_on_server_bulletin() -> None:
    harness = Harness(stanza_timeout_s=5.0)
    harness.coordinator.handle_offline_preview(1)
    harness.coordinator.track_offline_stanza()
    harness.coordinator.handle_offline_complete(1)

    assert harness.coordinator.is_complete is True
    assert harness.events[1] == WaOfflineResumeEvent(
        status="complete",
        total_stanzas=1,
        remaining_stanzas=0,
        forced=False,
    )
    harness.coordinator.reset()


async def test_offline_keeps_requesting_batches_until_queue_drains() -> None:
    harness = Harness(stanza_timeout_s=5.0)
    coordinator = harness.coordinator
    coordinator.handle_offline_preview(500)
    await _flush()
    assert len(harness.sent) == 1

    for _ in range(200):
        coordinator.track_offline_stanza()
    await _flush()
    assert len(harness.sent) == 1

    await asyncio.sleep(0.12)
    await _flush()
    assert len(harness.sent) == 2

    for _ in range(200):
        coordinator.track_offline_stanza()
    await asyncio.sleep(0.12)
    await _flush()
    assert len(harness.sent) == 3
    assert harness.sent == [build_offline_batch_node(200)] * 3

    for _ in range(100):
        coordinator.track_offline_stanza()
    await asyncio.sleep(0.12)
    await _flush()
    assert len(harness.sent) == 4

    await asyncio.sleep(0.2)
    await _flush()
    assert len(harness.sent) == 4
    coordinator.reset()


async def test_offline_stops_requesting_once_resume_completes() -> None:
    harness = Harness(stanza_timeout_s=5.0)
    coordinator = harness.coordinator
    coordinator.handle_offline_preview(500)
    await _flush()
    coordinator.track_offline_stanza()
    coordinator.handle_offline_complete(1)

    await asyncio.sleep(0.2)
    await _flush()

    assert coordinator.is_complete is True
    assert len(harness.sent) == 1
    coordinator.reset()


async def test_offline_retries_rejected_batch_request() -> None:
    attempts = 0
    events: list[WaOfflineResumeEvent] = []

    class _Runtime:
        async def send_node(self, node: BinaryNode) -> None:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise ValueError("socket write failed")

        def emit_offline_resume(self, event: WaOfflineResumeEvent) -> None:
            events.append(event)

    coordinator = WaOfflineResumeCoordinator(
        logger=create_noop_logger(), runtime=_Runtime(), stanza_timeout_s=5.0
    )
    coordinator.handle_offline_preview(500)
    await _flush()
    assert attempts == 1

    await asyncio.sleep(0.15)
    await _flush()

    assert attempts == 2
    assert coordinator.is_resuming is True
    coordinator.reset()


async def test_offline_gives_up_after_retry_budget() -> None:
    attempts = 0

    class _Runtime:
        async def send_node(self, node: BinaryNode) -> None:
            nonlocal attempts
            attempts += 1
            raise ValueError("socket write failed")

        def emit_offline_resume(self, event: WaOfflineResumeEvent) -> None:
            return None

    coordinator = WaOfflineResumeCoordinator(
        logger=create_noop_logger(), runtime=_Runtime(), stanza_timeout_s=5.0
    )
    coordinator.handle_offline_preview(500)
    await _flush()

    for _ in range(10):
        await asyncio.sleep(0.12)
        await _flush()

    assert attempts == 1 + 3
    coordinator.reset()


async def test_offline_ignores_rejection_from_torn_down_resume() -> None:
    attempts = 0
    release: asyncio.Event = asyncio.Event()
    fail_first = True

    class _Runtime:
        async def send_node(self, node: BinaryNode) -> None:
            nonlocal attempts
            attempts += 1
            if fail_first and attempts == 1:
                await release.wait()
                raise ValueError("stale socket")

        def emit_offline_resume(self, event: WaOfflineResumeEvent) -> None:
            return None

    coordinator = WaOfflineResumeCoordinator(
        logger=create_noop_logger(), runtime=_Runtime(), stanza_timeout_s=5.0
    )
    coordinator.handle_offline_preview(500)
    await _flush()
    assert attempts == 1

    coordinator.reset()
    coordinator.handle_offline_preview(500)
    await _flush()
    assert attempts == 2

    release.set()
    await _flush()
    await asyncio.sleep(0.2)
    await _flush()

    assert attempts == 2
    coordinator.reset()
