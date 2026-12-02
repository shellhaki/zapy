"""Port of ``retry-coordinator.test.ts`` plus unit checks for the vendored helpers."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field, replace
from types import SimpleNamespace
from typing import Any, cast

import pytest

from zapy._client.coordinators.retry import (
    MAX_RETRY_ATTEMPTS,
    WaParsedRetryRequest,
    WaRetryCoordinator,
    WaRetryCoordinatorOptions,
    WaRetryDecryptFailureContext,
    WaRetryOutboundMessageRecord,
    WaRetryParsedKey,
    WaRetryParsedKeyBundle,
    map_retry_reason_from_error,
    parse_retry_receipt_request,
    pick_retry_state_max,
)
from zapy._infra.log import create_noop_logger
from zapy._message.primitives.peer_data_operation import PeerDataOperationRequester
from zapy._proto import WAProto_pb2
from zapy._signal.session import (
    normalize_device_jid,
    parse_signal_address_from_jid,
)
from zapy._signal.types import (
    SignalPreKeyBundle,
    SignalPreKeyBundleOneTimeKey,
    SignalPreKeyBundleSignedKey,
)
from zapy._transport.types import BinaryNode


def _receipt_node(message_id: str, receipt_type: str) -> BinaryNode:
    return BinaryNode(
        tag="receipt",
        attrs={
            "id": message_id,
            "type": receipt_type,
            "from": "551100000000@s.whatsapp.net",
        },
        content=[],
    )


def _build_context(
    overrides: dict[str, Any] | None = None,
) -> WaRetryDecryptFailureContext:
    base: dict[str, Any] = {
        "message_node": BinaryNode(tag="message", attrs={}),
        "stanza_id": "msg-x",
        "sender_jid": "551100000000@s.whatsapp.net",
        "participant": None,
        "recipient": None,
        "t": None,
    }
    if overrides:
        base.update(overrides)
    return WaRetryDecryptFailureContext(**base)


class _PlaceholderHarness:
    """Fake peer-data operation plus captured emits (mirrors the TS harness)."""

    def __init__(
        self,
        max_age_days: float | None = None,
        me_jid: str | None = None,
    ) -> None:
        self.captured: list[list[dict[str, Any]]] = []
        self.emitted: list[Any] = []
        self._resolvers: list[asyncio.Future[list[dict[str, Any]]]] = []
        harness = self

        class _FakePdo:
            async def request(
                self,
                request_type: int,
                body: dict[str, Any],
                timeout_ms: int | None = None,
            ) -> list[dict[str, Any]]:
                harness.captured.append(
                    list(body.get("placeholderMessageResendRequest", []))
                )
                loop = asyncio.get_running_loop()
                future: asyncio.Future[list[dict[str, Any]]] = loop.create_future()
                harness._resolvers.append(future)
                return await future

            async def send(self, body: dict[str, Any]) -> dict[str, str]:
                return {"messageId": "unused"}

        self.coordinator = WaRetryCoordinator(
            WaRetryCoordinatorOptions(
                logger=create_noop_logger(),
                retry_store=cast(Any, None),
                signal_store=cast(Any, None),
                pre_key_store=cast(Any, None),
                session_store=cast(Any, None),
                sender_key_store=cast(Any, None),
                signal_protocol=None,
                session_resolver=None,
                signal_device_sync=None,
                signal_missing_pre_keys_sync=None,
                message_client=None,
                send_node=_never_send,
                get_current_credentials=_credentials_getter(me_jid),
                peer_data_operation=cast(PeerDataOperationRequester, _FakePdo()),
                emit_incoming_message=self.emitted.append,
                get_ab_prop_number=(
                    (lambda _name: max_age_days) if max_age_days is not None else None
                ),
            )
        )

    def resolve_next(self, results: list[dict[str, Any]]) -> None:
        resolver = self._resolvers.pop(0)
        if not resolver:
            raise AssertionError("no pending placeholder resend request to resolve")
        resolver.set_result(results)

    def enqueue(self, context: WaRetryDecryptFailureContext) -> bool:
        return self.coordinator._enqueue_placeholder_resend(context)

    async def flush(self) -> None:
        await self.coordinator._flush_placeholder_batch()


async def _never_send(_node: BinaryNode) -> None:
    raise AssertionError("send_node should not be called")


def _credentials_getter(me_jid: str | None) -> Any:
    def _get() -> Any:
        if me_jid is None:
            return None
        return SimpleNamespace(me_jid=me_jid, me_lid=None)

    return _get


def _make_web_message_info_bytes(remote_jid: str, stanza_id: str) -> bytes:
    return bytes(
        WAProto_pb2.WebMessageInfo(
            key=WAProto_pb2.MessageKey(
                id=stanza_id, remoteJid=remote_jid, fromMe=False
            ),
            messageTimestamp=1_700_000_000,
            message=WAProto_pb2.Message(conversation="recovered"),
        ).SerializeToString()
    )


async def _pump_until_request(harness: _PlaceholderHarness) -> None:
    """Yield until the background flush has issued its peer-data request."""
    for _ in range(1000):
        if harness._resolvers:
            return
        await asyncio.sleep(0)
    raise AssertionError("flush task never issued a request")


async def test_placeholder_resend_dedups_by_stanza_id_in_flight() -> None:
    harness = _PlaceholderHarness()
    harness.enqueue(_build_context({"stanza_id": "dup"}))
    harness.enqueue(_build_context({"stanza_id": "dup"}))
    harness.enqueue(_build_context({"stanza_id": "other"}))
    flush_task = asyncio.ensure_future(harness.flush())
    await _pump_until_request(harness)
    harness.resolve_next([])
    await flush_task
    assert len(harness.captured) == 1
    assert len(harness.captured[0]) == 2


async def test_placeholder_resend_skips_unavailable_fanout_subtypes() -> None:
    harness = _PlaceholderHarness()
    for stanza_id, subtype in (
        ("bot-msg", "bot_unavailable_fanout"),
        ("view-once-msg", "view_once_unavailable_fanout"),
        ("restricted-chat-msg", "acp_unavailable_fanout"),
    ):
        harness.enqueue(
            _build_context(
                {
                    "stanza_id": stanza_id,
                    "message_node": BinaryNode(
                        tag="message", attrs={"subtype": subtype}
                    ),
                }
            )
        )
    harness.enqueue(_build_context({"stanza_id": "normal"}))
    flush_task = asyncio.ensure_future(harness.flush())
    await _pump_until_request(harness)
    harness.resolve_next([])
    await flush_task
    assert len(harness.captured) == 1
    assert len(harness.captured[0]) == 1
    assert harness.captured[0][0]["messageKey"]["id"] == "normal"


async def test_placeholder_resend_drops_items_older_than_max_age() -> None:
    harness = _PlaceholderHarness()
    old_seconds = int(time.time()) - 31 * 24 * 60 * 60
    harness.enqueue(_build_context({"stanza_id": "too-old", "t": str(old_seconds)}))
    harness.enqueue(_build_context({"stanza_id": "fresh"}))
    flush_task = asyncio.ensure_future(harness.flush())
    await _pump_until_request(harness)
    harness.resolve_next([])
    await flush_task
    assert len(harness.captured) == 1
    assert len(harness.captured[0]) == 1


async def test_placeholder_resend_honours_ab_prop_age_window() -> None:
    harness = _PlaceholderHarness(max_age_days=1)
    old_seconds = int(time.time()) - 2 * 24 * 60 * 60
    harness.enqueue(_build_context({"stanza_id": "past-window", "t": str(old_seconds)}))
    harness.enqueue(_build_context({"stanza_id": "within-window"}))
    flush_task = asyncio.ensure_future(harness.flush())
    await _pump_until_request(harness)
    harness.resolve_next([])
    await flush_task
    assert len(harness.captured) == 1
    assert len(harness.captured[0]) == 1
    assert harness.captured[0][0]["messageKey"]["id"] == "within-window"


async def test_placeholder_resend_keys_self_sent_1_1_by_recipient_chat() -> None:
    harness = _PlaceholderHarness(me_jid="5511999999999@s.whatsapp.net")
    harness.enqueue(
        _build_context(
            {
                "stanza_id": "self-1",
                "sender_jid": "5511999999999:12@s.whatsapp.net",
                "message_node": BinaryNode(
                    tag="message",
                    attrs={"recipient": "5511777777777@s.whatsapp.net"},
                ),
            }
        )
    )
    flush_task = asyncio.ensure_future(harness.flush())
    await _pump_until_request(harness)
    harness.resolve_next([])
    await flush_task
    key = harness.captured[0][0]["messageKey"]
    assert key["remoteJid"] == "5511777777777@s.whatsapp.net"
    assert key["fromMe"] is True


async def test_placeholder_resend_strips_device_segments_from_group_keys() -> None:
    harness = _PlaceholderHarness(me_jid="5511999999999@s.whatsapp.net")
    harness.enqueue(
        _build_context(
            {
                "stanza_id": "grp-1",
                "sender_jid": "120363000000000000@g.us",
                "participant": "5511777777777:5@s.whatsapp.net",
            }
        )
    )
    harness.enqueue(
        _build_context(
            {
                "stanza_id": "grp-2",
                "sender_jid": "120363000000000000@g.us",
                "participant": "5511999999999:5@s.whatsapp.net",
            }
        )
    )
    flush_task = asyncio.ensure_future(harness.flush())
    await _pump_until_request(harness)
    harness.resolve_next([])
    await flush_task
    incoming, own = harness.captured[0]
    assert incoming["messageKey"]["remoteJid"] == "120363000000000000@g.us"
    assert incoming["messageKey"]["participant"] == "5511777777777@s.whatsapp.net"
    # wa-web omits the participant once the key is from-me.
    assert own["messageKey"]["fromMe"] is True
    assert "participant" not in own["messageKey"]


async def test_unavailable_message_requests_resend_for_plain_placeholder() -> None:
    harness = _PlaceholderHarness()
    queued = harness.coordinator.on_unavailable_message(
        _build_context(
            {
                "stanza_id": "fanout-1",
                "sender_jid": "551122223333@s.whatsapp.net",
                "message_node": BinaryNode(
                    tag="message",
                    attrs={"id": "fanout-1"},
                    content=[BinaryNode(tag="unavailable", attrs={})],
                ),
            }
        )
    )
    assert queued is True
    flush_task = asyncio.ensure_future(harness.flush())
    await _pump_until_request(harness)
    harness.resolve_next(
        [
            {
                "placeholderMessageResendResponse": {
                    "webMessageInfoBytes": _make_web_message_info_bytes(
                        "551122223333@s.whatsapp.net", "fanout-1"
                    )
                }
            }
        ]
    )
    await flush_task
    assert len(harness.captured) == 1
    assert len(harness.emitted) == 1
    assert harness.emitted[0].key.id == "fanout-1"
    assert harness.emitted[0].message["conversation"] == "recovered"


async def test_unavailable_message_skips_unrecoverable_placeholders() -> None:
    harness = _PlaceholderHarness()

    def build_unavailable(
        unavailable_attrs: dict[str, str], bot: bool = False
    ) -> WaRetryDecryptFailureContext:
        children = [BinaryNode(tag="unavailable", attrs=unavailable_attrs)]
        if bot:
            children.append(BinaryNode(tag="bot", attrs={"biz_bot": "1"}))
        return _build_context(
            {
                "stanza_id": f"skip-{unavailable_attrs}-{bot}",
                "message_node": BinaryNode(tag="message", attrs={}, content=children),
            }
        )

    assert (
        harness.coordinator.on_unavailable_message(build_unavailable({}, True)) is False
    )
    assert (
        harness.coordinator.on_unavailable_message(
            build_unavailable({"hosted": "true"})
        )
        is False
    )
    assert (
        harness.coordinator.on_unavailable_message(
            build_unavailable({"type": "view_once"})
        )
        is False
    )
    assert (
        harness.coordinator.on_unavailable_message(
            build_unavailable({"type": "sender_drop"})
        )
        is False
    )
    assert harness.captured == []


async def test_placeholder_resend_splits_queue_into_batches_of_32() -> None:
    harness = _PlaceholderHarness()
    for index in range(33):
        harness.enqueue(_build_context({"stanza_id": f"msg-{index}"}))
    flush_task = asyncio.ensure_future(harness.flush())
    await _pump_until_request(harness)
    harness.resolve_next([])
    await _pump_until_request(harness)
    harness.resolve_next([])
    await flush_task
    assert len(harness.captured) == 2
    assert len(harness.captured[0]) == 32
    assert len(harness.captured[1]) == 1


async def test_placeholder_resend_decodes_and_reemits_incoming_message() -> None:
    harness = _PlaceholderHarness()
    harness.enqueue(_build_context({"stanza_id": "recover-1"}))
    flush_task = asyncio.ensure_future(harness.flush())
    await _pump_until_request(harness)
    harness.resolve_next(
        [
            {
                "placeholderMessageResendResponse": {
                    "webMessageInfoBytes": _make_web_message_info_bytes(
                        "551122223333@s.whatsapp.net", "recover-1"
                    )
                }
            }
        ]
    )
    await flush_task
    assert len(harness.emitted) == 1
    event = harness.emitted[0]
    assert event.key.id == "recover-1"
    assert event.key.remote_jid == "551122223333@s.whatsapp.net"
    assert event.message["conversation"] == "recovered"


async def test_placeholder_resend_tolerates_missing_payload_bytes() -> None:
    harness = _PlaceholderHarness()
    harness.enqueue(_build_context({"stanza_id": "no-payload"}))
    flush_task = asyncio.ensure_future(harness.flush())
    await _pump_until_request(harness)
    harness.resolve_next([{"placeholderMessageResendResponse": {}}, {}])
    await flush_task
    assert harness.emitted == []


async def test_placeholder_resend_releases_in_flight_slots_after_batches() -> None:
    harness = _PlaceholderHarness()
    harness.enqueue(_build_context({"stanza_id": "msg-a"}))
    first_flush = asyncio.ensure_future(harness.flush())
    await _pump_until_request(harness)
    harness.resolve_next([])
    await first_flush
    harness.enqueue(_build_context({"stanza_id": "msg-a"}))
    second_flush = asyncio.ensure_future(harness.flush())
    await _pump_until_request(harness)
    harness.resolve_next([])
    await second_flush
    assert len(harness.captured) == 2


def _decrypt_shared_deps(
    sent_nodes: list[BinaryNode],
    increment: int,
    placeholder_requests: list[int] | None = None,
) -> dict[str, Any]:
    async def _request(
        request_type: int, body: dict[str, Any], timeout_ms: int | None = None
    ) -> list[dict[str, Any]]:
        if placeholder_requests is not None:
            placeholder_requests.append(1)
        return []

    async def _send(body: dict[str, Any]) -> dict[str, str]:
        return {"messageId": "unused"}

    return {
        "logger": create_noop_logger(),
        "retry_store": SimpleNamespace(
            get_ttl_ms=lambda: 60_000,
            increment_inbound_counter=_increment_counter(increment),
            cleanup_expired=_cleanup_expired(),
        ),
        "signal_store": SimpleNamespace(
            get_registration_info=_registration_info(),
            get_signed_pre_key=_signed_pre_key(),
        ),
        "pre_key_store": SimpleNamespace(
            get_or_gen_single_pre_key=_single_pre_key(),
            mark_key_as_uploaded=_mark_uploaded(),
        ),
        "session_store": None,
        "sender_key_store": None,
        "signal_protocol": None,
        "session_resolver": None,
        "signal_device_sync": None,
        "signal_missing_pre_keys_sync": None,
        "message_client": None,
        "send_node": _capture_send(sent_nodes),
        "get_current_credentials": lambda: None,
        "peer_data_operation": (
            SimpleNamespace(request=_request, send=_send)
            if placeholder_requests is not None
            else None
        ),
    }


def _increment_counter(value: int) -> Any:
    async def _counter(
        message_id: str, requester_jid: str, updated_at_ms: int, expires_at_ms: int
    ) -> int:
        return value

    return _counter


def _cleanup_expired() -> Any:
    async def _cleanup(now_ms: int) -> int:
        return 0

    return _cleanup


def _registration_info() -> Any:
    async def _info() -> Any:
        return SimpleNamespace(
            registration_id=42,
            identity_key_pair=SimpleNamespace(pub_key=bytes(32), priv_key=bytes(32)),
        )

    return _info


def _signed_pre_key() -> Any:
    async def _key() -> Any:
        return SimpleNamespace(
            key_id=7,
            key_pair=SimpleNamespace(pub_key=bytes(32), priv_key=bytes(32)),
            signature=bytes(64),
        )

    return _key


def _single_pre_key() -> Any:
    async def _key(generator: Any) -> Any:
        assert callable(generator)
        return SimpleNamespace(
            key_id=11,
            key_pair=SimpleNamespace(pub_key=bytes(32), priv_key=bytes(32)),
        )

    return _key


def _mark_uploaded() -> Any:
    async def _mark(key_id: int) -> None:
        return None

    return _mark


def _capture_send(sent_nodes: list[BinaryNode]) -> Any:
    async def _send(node: BinaryNode) -> None:
        sent_nodes.append(node)

    return _send


def _decrypt_coordinator(
    deps: dict[str, Any], with_placeholder: bool, emitted: list[Any]
) -> WaRetryCoordinator:
    options = WaRetryCoordinatorOptions(
        logger=deps["logger"],
        retry_store=deps["retry_store"],
        signal_store=deps["signal_store"],
        pre_key_store=deps["pre_key_store"],
        session_store=deps["session_store"],
        sender_key_store=deps["sender_key_store"],
        signal_protocol=deps["signal_protocol"],
        session_resolver=deps["session_resolver"],
        signal_device_sync=deps["signal_device_sync"],
        signal_missing_pre_keys_sync=deps["signal_missing_pre_keys_sync"],
        message_client=deps["message_client"],
        send_node=deps["send_node"],
        get_current_credentials=deps["get_current_credentials"],
        peer_data_operation=(deps["peer_data_operation"] if with_placeholder else None),
        emit_incoming_message=emitted.append if with_placeholder else None,
    )
    return WaRetryCoordinator(options)


async def _drain_deferred_queue() -> None:
    await asyncio.sleep(0)
    await asyncio.sleep(0.35)


async def test_mobile_primary_keeps_sending_retry_receipts() -> None:
    sent_nodes: list[BinaryNode] = []
    emitted: list[Any] = []
    placeholder_requests: list[int] = []
    deps = _decrypt_shared_deps(sent_nodes, 4, placeholder_requests)
    fresh_t = str(int(time.time()))
    context = _build_context({"stanza_id": "mobile-1", "t": fresh_t})

    # Mobile primary: placeholder deps withheld, a high retry count must still
    # go out as a retry receipt.
    mobile_coordinator = _decrypt_coordinator(deps, False, emitted)
    assert (
        await mobile_coordinator.on_decrypt_failure(context, ValueError("boom")) is True
    )
    await _drain_deferred_queue()
    assert placeholder_requests == []
    assert emitted == []
    # Mobile: retry receipt + transport ack (no placeholder).
    assert len(sent_nodes) == 2
    assert sent_nodes[0].tag == "receipt"
    assert sent_nodes[0].attrs["type"] == "retry"
    assert sent_nodes[1].tag == "ack"
    assert sent_nodes[1].attrs["class"] == "message"
    assert sent_nodes[1].attrs["error"] == "500"

    # Companion: the same retry count delegates to placeholder resend; the
    # stanza is still acked.
    companion_coordinator = _decrypt_coordinator(deps, True, emitted)
    assert (
        await companion_coordinator.on_decrypt_failure(
            _build_context({"stanza_id": "companion-1", "t": fresh_t}),
            ValueError("boom"),
        )
        is True
    )
    await _drain_deferred_queue()
    # Only an ack was added for the companion path (no retry receipt).
    assert len(sent_nodes) == 3
    assert sent_nodes[2].tag == "ack"
    assert sent_nodes[2].attrs["class"] == "message"
    assert placeholder_requests == [1]


async def test_decrypt_failure_sends_count_3_with_keys_before_delegating() -> None:
    sent_nodes: list[BinaryNode] = []
    placeholder_requests: list[int] = []
    deps = _decrypt_shared_deps(sent_nodes, 3, placeholder_requests)
    coordinator = _decrypt_coordinator(deps, True, [])

    context = _build_context({"stanza_id": "ladder-3", "t": str(int(time.time()))})
    assert await coordinator.on_decrypt_failure(context, ValueError("boom")) is True
    await _drain_deferred_queue()

    assert placeholder_requests == []
    assert len(sent_nodes) == 2
    receipt = sent_nodes[0]
    assert receipt.tag == "receipt"
    assert receipt.attrs["type"] == "retry"
    assert isinstance(receipt.content, list)
    retry_child = next(child for child in receipt.content if child.tag == "retry")
    assert retry_child.attrs["count"] == "3"
    assert any(child.tag == "keys" for child in receipt.content)
    assert sent_nodes[1].tag == "ack"


async def test_decrypt_failure_gives_up_past_retry_ceiling() -> None:
    sent_nodes: list[BinaryNode] = []
    placeholder_requests: list[int] = []
    deps = _decrypt_shared_deps(
        sent_nodes, MAX_RETRY_ATTEMPTS + 1, placeholder_requests
    )
    coordinator = _decrypt_coordinator(deps, True, [])

    handled = await coordinator.on_decrypt_failure(
        _build_context(
            {
                "stanza_id": "over-limit",
                "t": str(int(time.time())),
            }
        ),
        ValueError("signal session not found"),
    )
    assert handled is True
    await _drain_deferred_queue()
    # Past the ceiling: no retry receipt, no placeholder, only the consuming ack.
    assert len(sent_nodes) == 1
    assert sent_nodes[0].tag == "ack"
    assert sent_nodes[0].attrs["class"] == "message"
    assert sent_nodes[0].attrs["error"] == "500"
    assert placeholder_requests == []


@dataclass
class _ControlledRetryStore:
    """Blocking fake store (mirrors the TS ``ControlledRetryStore``)."""

    record: WaRetryOutboundMessageRecord | None
    _block_first_get: bool = True
    _first_get_started: asyncio.Event = field(default_factory=asyncio.Event)
    _release_first_get: asyncio.Event = field(default_factory=asyncio.Event)
    state_transitions: list[str] = field(default_factory=list)

    async def get_outbound_requester_status(
        self, message_id: str, requester_device_jid: str
    ) -> None:
        return None

    def get_ttl_ms(self) -> int:
        return 60_000

    async def upsert_outbound_message(self, record: Any) -> None:
        self.record = record

    async def delete_outbound_message(self, message_id: str) -> int:
        if self.record is None or self.record.message_id != message_id:
            return 0
        self.record = None
        return 1

    async def get_outbound_message(self, message_id: str) -> Any | None:
        if self.record is None or self.record.message_id != message_id:
            return None
        if self._block_first_get:
            self._block_first_get = False
            self._first_get_started.set()
            await self._release_first_get.wait()
        return replace(self.record)

    async def update_outbound_message_state(
        self, message_id: str, state: Any, updated_at_ms: int, expires_at_ms: int
    ) -> None:
        if self.record is not None and self.record.message_id == message_id:
            self.record = replace(
                self.record,
                state=state,
                updated_at_ms=updated_at_ms,
                expires_at_ms=expires_at_ms,
            )
            self.state_transitions.append(state)

    async def mark_outbound_requester_delivered(
        self,
        message_id: str,
        requester_device_jid: str,
        updated_at_ms: int,
        expires_at_ms: int,
    ) -> None:
        return None

    async def increment_inbound_counter(
        self,
        message_id: str,
        requester_jid: str,
        updated_at_ms: int,
        expires_at_ms: int,
    ) -> int:
        return 0

    async def cleanup_expired(self, now_ms: int) -> int:
        return 0

    async def clear(self) -> None:
        self.record = None


async def test_track_outbound_receipt_serializes_per_message_id() -> None:
    now_ms = int(time.time() * 1000)
    retry_store = _ControlledRetryStore(
        record=WaRetryOutboundMessageRecord(
            message_id="msg-1",
            to_jid="551100000000@s.whatsapp.net",
            replay_mode="plaintext",
            replay_payload={
                "mode": "plaintext",
                "to": "551100000000@s.whatsapp.net",
                "type": "text",
                "plaintext": b"\x01\x02\x03",
            },
            state="pending",
            updated_at_ms=now_ms,
            expires_at_ms=now_ms + 60_000,
        )
    )
    coordinator = WaRetryCoordinator(
        WaRetryCoordinatorOptions(
            logger=create_noop_logger(),
            retry_store=cast(Any, retry_store),
            signal_store=cast(Any, None),
            pre_key_store=cast(Any, None),
            session_store=cast(Any, None),
            sender_key_store=cast(Any, None),
            signal_protocol=None,
            session_resolver=None,
            signal_device_sync=None,
            signal_missing_pre_keys_sync=None,
            message_client=None,
            send_node=_capture_send([]),
            get_current_credentials=lambda: None,
        )
    )

    delivery_tracking = asyncio.ensure_future(
        coordinator.track_outbound_receipt(_receipt_node("msg-1", "delivery"))
    )
    await retry_store._first_get_started.wait()

    read_tracking = asyncio.ensure_future(
        coordinator.track_outbound_receipt(_receipt_node("msg-1", "read"))
    )
    retry_store._release_first_get.set()

    await asyncio.gather(delivery_tracking, read_tracking)

    assert retry_store.record is not None
    assert retry_store.record.state == "read"
    assert retry_store.state_transitions == ["delivered", "read"]


def _build_key_bundle_request(
    retry_count: int, requester_jid: str
) -> WaParsedRetryRequest:
    return WaParsedRetryRequest(
        type="retry",
        stanza_id=f"retry-{retry_count}",
        sender_jid=requester_jid,
        offline=False,
        is_lid=False,
        original_msg_id="churn-msg",
        retry_count=retry_count,
        reg_id=555,
        key_bundle=WaRetryParsedKeyBundle(
            identity=bytes(33),
            key=WaRetryParsedKey(id=1, public_key=bytes(32)),
            skey=WaRetryParsedKey(id=2, public_key=bytes(32), signature=bytes(64)),
        ),
    )


def _session_coordinator(
    session_store: Any,
    signal_protocol: Any,
    missing_pre_keys_sync: Any,
    sender_key_store: Any = None,
) -> WaRetryCoordinator:
    return WaRetryCoordinator(
        WaRetryCoordinatorOptions(
            logger=create_noop_logger(),
            retry_store=SimpleNamespace(get_ttl_ms=lambda: 60_000),
            signal_store=cast(Any, None),
            pre_key_store=cast(Any, None),
            session_store=session_store,
            sender_key_store=sender_key_store,
            signal_protocol=signal_protocol,
            session_resolver=None,
            signal_device_sync=None,
            signal_missing_pre_keys_sync=missing_pre_keys_sync,
            message_client=None,
            send_node=_capture_send([]),
            get_current_credentials=lambda: None,
        )
    )


async def test_session_update_reuses_compatible_session() -> None:
    existing_session = SimpleNamespace(
        remote=SimpleNamespace(reg_id=555, pub_key=bytes(33)),
        alice_base_key=bytes([9, 9, 9]),
    )
    establish_options: list[dict[str, Any]] = []

    async def _establish(address: Any, bundle: Any, **kwargs: Any) -> Any:
        establish_options.append(kwargs)
        return existing_session

    async def _get_session(address: Any) -> Any:
        return existing_session

    coordinator = _session_coordinator(
        session_store=SimpleNamespace(
            get_session=_get_session,
            delete_session=_delete_noop(),
        ),
        signal_protocol=SimpleNamespace(establish_outgoing_session=_establish),
        missing_pre_keys_sync=None,
        sender_key_store=SimpleNamespace(mark_forget_sender_key=_mark_forget()),
    )

    requester_jid = "551100000000:3@s.whatsapp.net"
    address = parse_signal_address_from_jid(requester_jid)
    ready = await coordinator._update_local_session_from_retry_request(
        _build_key_bundle_request(2, requester_jid),
        requester_jid,
        address,
        normalize_device_jid(requester_jid),
    )
    assert ready is True
    # The keyBundle establish reuses the existing session rather than minting
    # a fresh base key on every retry.
    assert establish_options == [{"reuse_existing": True}]


def _delete_noop() -> Any:
    async def _delete(address: Any) -> None:
        return None

    return _delete


def _mark_forget() -> Any:
    async def _mark(group_id: str, participants: Any) -> int:
        return 0

    return _mark


async def test_session_update_resets_session_on_repeated_base_key() -> None:
    existing_session = SimpleNamespace(
        remote=SimpleNamespace(reg_id=555, pub_key=bytes(33)),
        alice_base_key=bytes([7, 7, 7]),
    )
    delete_count = 0
    fetch_count = 0

    async def _delete(address: Any) -> None:
        nonlocal delete_count
        delete_count += 1

    async def _establish(address: Any, bundle: Any, **kwargs: Any) -> Any:
        return existing_session

    async def _fetch(targets: Any) -> Any:
        nonlocal fetch_count
        fetch_count += 1
        return [
            SimpleNamespace(
                user_jid="551100000000@s.whatsapp.net",
                devices=(
                    SimpleNamespace(
                        device_jid="551100000000:3@s.whatsapp.net",
                        bundle=SignalPreKeyBundle(
                            reg_id=555,
                            identity=bytes(33),
                            signed_key=SignalPreKeyBundleSignedKey(
                                id=2, public_key=bytes(32), signature=bytes(64)
                            ),
                            one_time_key=SignalPreKeyBundleOneTimeKey(
                                id=1, public_key=bytes(32)
                            ),
                        ),
                    ),
                ),
            )
        ]

    async def _get_session(address: Any) -> Any:
        return existing_session

    coordinator = _session_coordinator(
        session_store=SimpleNamespace(
            get_session=_get_session,
            delete_session=_delete,
        ),
        signal_protocol=SimpleNamespace(establish_outgoing_session=_establish),
        missing_pre_keys_sync=SimpleNamespace(fetch_missing_pre_keys=_fetch),
        sender_key_store=SimpleNamespace(mark_forget_sender_key=_mark_forget()),
    )

    requester_jid = "551100000000:3@s.whatsapp.net"
    address = parse_signal_address_from_jid(requester_jid)
    normalized = normalize_device_jid(requester_jid)

    async def run(retry_count: int) -> bool:
        return await coordinator._update_local_session_from_retry_request(
            _build_key_bundle_request(retry_count, requester_jid),
            requester_jid,
            address,
            normalized,
        )

    # Retry 2 only records the session base key.
    await run(2)
    assert delete_count == 0
    assert fetch_count == 0

    # Retry 3 sees the same (reused) base key and forces a clean session:
    # delete + fetch fresh prekeys + re-establish.
    assert await run(3) is True
    assert delete_count == 1
    assert fetch_count == 1


def test_map_retry_reason_from_error_matches_known_errors() -> None:
    assert map_retry_reason_from_error(ValueError("no session")) == 1
    assert map_retry_reason_from_error(ValueError("invalid signature")) == 5
    assert map_retry_reason_from_error(ValueError("broadcast ephemeral")) == 10
    assert map_retry_reason_from_error(ValueError("unknown companion")) == 11
    assert map_retry_reason_from_error(ValueError("adv failure")) == 12
    assert map_retry_reason_from_error(ValueError("status revoke delay")) == 13
    assert map_retry_reason_from_error(ValueError("something else")) is None


def test_pick_retry_state_max_prefers_advanced_state() -> None:
    assert pick_retry_state_max("pending", "delivered") == "delivered"
    assert pick_retry_state_max("read", "played") == "played"
    assert pick_retry_state_max("read", "delivered") == "read"


def test_parse_retry_receipt_request_round_trip() -> None:
    node = BinaryNode(
        tag="receipt",
        attrs={"id": "s-1", "from": "a@s.whatsapp.net", "type": "retry"},
        content=[
            BinaryNode(tag="retry", attrs={"count": "2", "id": "m-1", "t": "9"}),
            BinaryNode(tag="registration", attrs={}, content=b"\x00\x00\x00\x2a"),
        ],
    )
    request = parse_retry_receipt_request(node, ["a@s.whatsapp.net"])
    assert request is not None
    assert request.original_msg_id == "m-1"
    assert request.retry_count == 2
    assert request.reg_id == 42
    assert request.t == "9"
    assert request.key_bundle is None

    mismatched_to = BinaryNode(
        tag="receipt",
        attrs={
            "id": "s-1",
            "from": "a@s.whatsapp.net",
            "to": "other@s.whatsapp.net",
            "type": "retry",
        },
        content=[
            BinaryNode(tag="retry", attrs={"count": "1", "id": "m-1"}),
            BinaryNode(tag="registration", attrs={}, content=b"\x00\x00\x00\x2a"),
        ],
    )

    assert parse_retry_receipt_request(_receipt_node("m-1", "delivery")) is None
    with pytest.raises(ValueError, match="missing id/from"):
        parse_retry_receipt_request(
            BinaryNode(tag="receipt", attrs={"type": "retry"}, content=[])
        )
    with pytest.raises(ValueError, match="missing retry child"):
        parse_retry_receipt_request(_receipt_node("s-1", "retry"))
    with pytest.raises(ValueError, match="does not match local device"):
        parse_retry_receipt_request(mismatched_to, ["a@s.whatsapp.net"])
    # A receipt without a `to` attr skips device validation, like the oracle.
    assert parse_retry_receipt_request(mismatched_to, None) is not None
