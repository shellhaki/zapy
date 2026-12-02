"""Passive post-connect tasks tests (mirrors the passive-tasks cases)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import Any

# NOTE: the store import stays first — importing `zapy._auth.types` before
# any `zapy._store` module trips a pre-existing store/auth/signal cycle.
from zapy._store.contracts.pre_key import WaPreKeyStore
from zapy._store.contracts.signal import WaSignalStore
from zapy._auth.types import WaAuthCredentials
from zapy._client.coordinators.passive_tasks import (
    WaPassiveDigestSync,
    WaPassiveRotateKey,
    WaPassiveTasksCoordinator,
    WaPassiveTasksRuntime,
)
from zapy._crypto.curves.types import SignalKeyPair
from zapy._infra.log import create_noop_logger
from zapy._signal.api.digest_sync import (
    SignalDigestPrefetchedLocalKeyBundle,
    SignalDigestValidationResult,
)
from zapy._signal.api.rotate_key import SignalRotateKeyResult
from zapy._signal.types import PreKeyRecord, RegistrationInfo, SignedPreKeyRecord
from zapy._transport.types import BinaryNode


def _make_credentials() -> WaAuthCredentials:
    pair = SignalKeyPair(pub_key=b"\x01" * 32, priv_key=b"\x02" * 32)
    return WaAuthCredentials(
        noise_key_pair=pair,
        registration_info=RegistrationInfo(registration_id=1, identity_key_pair=pair),
        signed_pre_key=SignedPreKeyRecord(
            key_id=1, key_pair=pair, signature=b"\x03" * 64
        ),
        adv_secret_key=b"\x04" * 32,
        me_jid="551100000000@s.whatsapp.net",
    )


class _StubSignalStore(WaSignalStore):
    async def get_registration_info(self) -> RegistrationInfo | None:
        return None

    async def set_registration_info(self, info: RegistrationInfo) -> None:
        pass

    async def get_signed_pre_key(self) -> SignedPreKeyRecord | None:
        return None

    async def set_signed_pre_key(self, record: SignedPreKeyRecord) -> None:
        pass

    async def get_signed_pre_key_by_id(self, key_id: int) -> SignedPreKeyRecord | None:
        return None

    async def set_signed_pre_key_rotation_ts(self, value: int | None) -> None:
        pass

    async def get_signed_pre_key_rotation_ts(self) -> int | None:
        return int(time.time() * 1000)

    async def clear(self) -> None:
        pass


class _StubPreKeyStore(WaPreKeyStore):
    async def put_pre_key(self, record: PreKeyRecord) -> None:
        pass

    async def get_or_gen_pre_keys(
        self,
        count: int | float,
        generator: Callable[[int], PreKeyRecord | Awaitable[PreKeyRecord]],
    ) -> list[PreKeyRecord]:
        return []

    async def get_pre_key_by_id(self, key_id: int) -> PreKeyRecord | None:
        return None

    async def get_pre_keys_by_id(self, key_ids: list[int]) -> list[PreKeyRecord | None]:
        return [None for _ in key_ids]

    async def consume_pre_key_by_id(self, key_id: int) -> PreKeyRecord | None:
        return None

    async def get_or_gen_single_pre_key(
        self, generator: Callable[[int], PreKeyRecord | Awaitable[PreKeyRecord]]
    ) -> PreKeyRecord:
        raise AssertionError("unused in these tests")

    async def mark_key_as_uploaded(self, key_id: int) -> None:
        pass

    async def set_server_has_pre_keys(self, value: bool) -> None:
        pass

    async def get_server_has_pre_keys(self) -> bool:
        return True

    async def clear(self) -> None:
        pass


class _FakeDigestSync(WaPassiveDigestSync):
    async def validate_local_key_bundle(
        self,
        prefetched: SignalDigestPrefetchedLocalKeyBundle | None = None,
    ) -> SignalDigestValidationResult:
        return SignalDigestValidationResult(
            valid=True, should_reupload=False, reason="ok", pre_key_count=10
        )


class _FakeRotateKey(WaPassiveRotateKey):
    async def rotate_signed_pre_key(
        self, timeout_ms: float | None = None
    ) -> SignalRotateKeyResult:
        return SignalRotateKeyResult(should_digest_key=False)


class _FakePassiveRuntime(WaPassiveTasksRuntime):
    def __init__(
        self,
        *,
        take_dangling_receipts: Callable[[], list[BinaryNode]],
        send_node_direct: Callable[[BinaryNode], Awaitable[None]],
        should_queue_dangling_receipt: Callable[[BinaryNode, Exception], bool]
        | None = None,
        requeue_dangling_receipt: Callable[[BinaryNode], None] | None = None,
    ) -> None:
        self._take = take_dangling_receipts
        self._send = send_node_direct
        self._should_queue = should_queue_dangling_receipt or (
            lambda _node, _error: True
        )
        self._requeued: list[BinaryNode] = []
        self._requeue_override = requeue_dangling_receipt
        self.settled = False

    @property
    def requeued(self) -> list[BinaryNode]:
        return self._requeued

    async def query_with_context(
        self,
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
        options: Any = None,
    ) -> BinaryNode:
        if context == "passive.active":
            self.settled = True
        return BinaryNode(tag="iq", attrs={})

    def get_current_credentials(self) -> WaAuthCredentials | None:
        return _make_credentials()

    async def persist_server_has_pre_keys(self, value: bool) -> None:
        pass

    async def send_node_direct(self, node: BinaryNode) -> None:
        await self._send(node)

    def take_dangling_receipts(self) -> list[BinaryNode]:
        return self._take()

    def requeue_dangling_receipt(self, node: BinaryNode) -> None:
        if self._requeue_override is not None:
            self._requeue_override(node)
        else:
            self._requeued.append(node)

    def should_queue_dangling_receipt(self, node: BinaryNode, error: Exception) -> bool:
        return self._should_queue(node, error)

    def sync_ab_props(self) -> None:
        pass

    async def send_initial_presence(self) -> None:
        pass


def _make_receipt_node(stanza_id: str) -> BinaryNode:
    return BinaryNode(
        tag="receipt", attrs={"id": stanza_id, "to": f"{stanza_id}@s.whatsapp.net"}
    )


async def _wait_for(
    predicate: Callable[[], bool], message: str, timeout_s: float = 5.0
) -> None:
    deadline = time.time() + timeout_s
    while not predicate():
        if time.time() > deadline:
            raise AssertionError(message)
        await asyncio.sleep(0.001)


def _make_coordinator(
    runtime: _FakePassiveRuntime,
) -> WaPassiveTasksCoordinator:
    return WaPassiveTasksCoordinator(
        logger=create_noop_logger(),
        signal_store=_StubSignalStore(),
        pre_key_store=_StubPreKeyStore(),
        signal_digest_sync=_FakeDigestSync(),
        signal_rotate_key=_FakeRotateKey(),
        runtime=runtime,
    )


async def test_flushes_dangling_receipts_concurrently_in_batches() -> None:
    concurrency = 0
    max_concurrency = 0
    sent: list[str] = []
    nodes = [_make_receipt_node(f"r{i}") for i in range(6)]

    async def _send(node: BinaryNode) -> None:
        nonlocal concurrency, max_concurrency
        concurrency += 1
        max_concurrency = max(max_concurrency, concurrency)
        await asyncio.sleep(0)
        node_id = node.attrs.get("id")
        assert node_id is not None
        sent.append(node_id)
        concurrency -= 1

    runtime = _FakePassiveRuntime(
        take_dangling_receipts=lambda: nodes, send_node_direct=_send
    )
    coordinator = _make_coordinator(runtime)
    coordinator.start_passive_tasks_after_connect()
    await _wait_for(lambda: runtime.settled, "passive tasks never finished")
    assert len(sent) == 6
    assert max_concurrency > 1, (
        f"expected concurrent sends but max was {max_concurrency}"
    )
    assert max_concurrency <= 4, (
        f"expected at most 4 concurrent sends but got {max_concurrency}"
    )


async def test_requeues_remaining_receipts_on_transient_error() -> None:
    requeued: list[BinaryNode] = []
    nodes = [_make_receipt_node(f"r{i}") for i in range(6)]

    async def _send(node: BinaryNode) -> None:
        if node.attrs.get("id") == "r1":
            raise ValueError("transient")

    runtime = _FakePassiveRuntime(
        take_dangling_receipts=lambda: nodes,
        send_node_direct=_send,
        should_queue_dangling_receipt=lambda _node, _error: True,
        requeue_dangling_receipt=lambda node: requeued.append(node),
    )
    coordinator = _make_coordinator(runtime)
    coordinator.start_passive_tasks_after_connect()
    await _wait_for(lambda: runtime.settled, "passive tasks never finished")
    requeued_ids = [node.attrs.get("id") for node in requeued]
    assert "r1" in requeued_ids
    assert "r4" in requeued_ids
    assert "r5" in requeued_ids


async def test_drops_non_retryable_receipt_errors_without_stopping() -> None:
    sent: list[str] = []
    nodes = [_make_receipt_node(f"r{i}") for i in range(3)]

    async def _send(node: BinaryNode) -> None:
        if node.attrs.get("id") == "r1":
            raise ValueError("permanent")
        node_id = node.attrs.get("id")
        assert node_id is not None
        sent.append(node_id)

    runtime = _FakePassiveRuntime(
        take_dangling_receipts=lambda: nodes,
        send_node_direct=_send,
        should_queue_dangling_receipt=lambda _node, _error: False,
    )
    coordinator = _make_coordinator(runtime)
    coordinator.start_passive_tasks_after_connect()
    await _wait_for(lambda: runtime.settled, "passive tasks never finished")
    assert sent == ["r0", "r2"]
