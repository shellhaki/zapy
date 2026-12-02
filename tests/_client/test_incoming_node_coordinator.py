"""Incoming-node coordinator tests (incoming-node cases of ``coordinators.test.ts``).

Only cases exercising the dispatcher itself run here, with a fully mocked
runtime and offline resume: handler registration, stanza filters plus ack,
success/failure filter bypass, offline tracking, and info-bulletin dispatch.
"""

from __future__ import annotations

from typing import Any

from zapy._auth.types import WaSuccessPersistAttributes
from zapy._client import types as _client_types
from zapy._client.coordinators.incoming_node import (
    WaIncomingNodeCoordinator,
    WaIncomingNodeCoordinatorOptions,
    WaStreamControlNodeResult,
)
from zapy._client.events import incoming as _incoming
from zapy._infra.log import create_noop_logger
from zapy._transport.types import BinaryNode


class _RuntimeStub:
    """Fully mocked incoming-node runtime; records the asserted emissions."""

    def __init__(self) -> None:
        self.sent: list[BinaryNode] = []
        self.unhandled: list[Any] = []
        self.notifications: list[Any] = []
        self.success_nodes = 0
        self.failures = 0
        self.dispatched = 0
        self.clock_updates: list[int] = []
        self.persisted: list[WaSuccessPersistAttributes] = []

    async def handle_stream_control_result(
        self, result: WaStreamControlNodeResult
    ) -> None:
        return None

    async def persist_success_attributes(
        self, attributes: WaSuccessPersistAttributes
    ) -> None:
        self.persisted.append(attributes)

    def emit_success_node(self, node: BinaryNode) -> None:
        self.success_nodes += 1

    def update_clock_skew_from_success(self, server_unix_seconds: int) -> None:
        self.clock_updates.append(server_unix_seconds)

    def should_warmup_media_conn(self) -> bool:
        return False

    async def warmup_media_conn(self) -> None:
        return None

    async def persist_routing_info(self, routing_info: bytes) -> None:
        return None

    def try_resolve_pending_node(self, node: BinaryNode) -> bool:
        return False

    async def handle_generic_incoming_node(self, node: BinaryNode) -> bool:
        return False

    async def handle_incoming_iq_set_node(self, node: BinaryNode) -> bool:
        return False

    async def handle_link_code_notification_node(self, node: BinaryNode) -> bool:
        return False

    async def handle_companion_reg_refresh_notification_node(
        self, node: BinaryNode
    ) -> bool:
        return False

    async def handle_incoming_message_node(self, node: BinaryNode) -> bool:
        return False

    async def send_node(self, node: BinaryNode) -> None:
        self.sent.append(node)

    async def handle_incoming_retry_receipt(self, node: BinaryNode) -> None:
        return None

    def handle_media_retry_notification(self, node: BinaryNode) -> None:
        return None

    async def track_outbound_receipt(self, node: BinaryNode) -> None:
        return None

    def emit_incoming_receipt(self, event: Any) -> None:
        return None

    def emit_incoming_presence(self, event: Any) -> None:
        return None

    def emit_incoming_chatstate(self, event: Any) -> None:
        return None

    def emit_incoming_call(self, event: Any) -> None:
        return None

    def get_current_credentials(self) -> Any | None:
        return None

    def emit_incoming_failure(self, event: Any) -> None:
        self.failures += 1

    def emit_incoming_error_stanza(self, event: Any) -> None:
        return None

    def emit_incoming_notification(self, event: Any) -> None:
        self.notifications.append(event)

    def emit_offline_thread_metadata(self, event: Any) -> None:
        return None

    def emit_mex_notification(self, event: Any) -> None:
        return None

    def emit_registration_code(self, event: Any) -> None:
        return None

    def emit_account_takeover_notice(self, event: Any) -> None:
        return None

    def emit_group_event(self, event: Any) -> None:
        return None

    def emit_business_event(self, event: Any) -> None:
        return None

    def emit_picture_event(self, event: Any) -> None:
        return None

    def emit_unhandled_incoming_node(self, event: Any) -> None:
        self.unhandled.append(event)

    async def sync_app_state(self) -> None:
        return None

    def stop_comms(self) -> None:
        return None

    async def disconnect(self, reason: str, is_logout: bool, code: int | None) -> None:
        return None

    async def clear_stored_credentials(self) -> None:
        return None

    def parse_dirty_bits(self, nodes: list[BinaryNode]) -> list[Any]:
        return []

    async def handle_dirty_bits(self, dirty_bits: list[Any]) -> None:
        return None


class _OfflineResumeStub:
    """Offline-resume double recording preview/complete hooks."""

    def __init__(self) -> None:
        self.tracked = 0
        self.preview_counts: list[int] = []
        self.complete_calls = 0

    def track_offline_stanza(self) -> None:
        self.tracked += 1

    def handle_offline_preview(self, stanza_count: int) -> None:
        self.preview_counts.append(stanza_count)

    def handle_offline_complete(self, stanza_count: int) -> None:
        self.complete_calls += 1

    def reset(self) -> None:
        return None

    @property
    def is_complete(self) -> bool:
        return False

    @property
    def is_resuming(self) -> bool:
        return False


def _coordinator(
    runtime: _RuntimeStub, offline: _OfflineResumeStub
) -> WaIncomingNodeCoordinator:
    return WaIncomingNodeCoordinator(
        WaIncomingNodeCoordinatorOptions(
            logger=create_noop_logger(),
            runtime=runtime,
            offline_resume=offline,
        )
    )


async def test_supports_dynamic_handler_registration() -> None:
    runtime = _RuntimeStub()
    coordinator = _coordinator(runtime, _OfflineResumeStub())

    handled = 0

    async def _handler(node: BinaryNode) -> bool:
        nonlocal handled
        handled += 1
        return True

    unregister = coordinator.register_incoming_handler(
        _client_types.WaIncomingNodeHandlerRegistration(tag="custom", handler=_handler)
    )

    await coordinator.handle_incoming_node(BinaryNode(tag="custom", attrs={}))
    assert handled == 1

    unregister()
    await coordinator.handle_incoming_node(BinaryNode(tag="custom", attrs={}))
    assert handled == 1
    assert len(runtime.unhandled) == 1


async def test_runs_stanza_filters_and_acks_blocked_tags() -> None:
    runtime = _RuntimeStub()
    coordinator = _coordinator(runtime, _OfflineResumeStub())

    seen: list[BinaryNode] = []

    def _filter(node: BinaryNode) -> bool:
        seen.append(node)
        return node.attrs.get("sender_pn") == "5511999990000"

    unregister = coordinator.register_incoming_stanza_filter(_filter)

    await coordinator.handle_incoming_node(
        BinaryNode(
            tag="message",
            attrs={
                "id": "MSG1",
                "from": "5511999990000@s.whatsapp.net",
                "sender_pn": "5511999990000",
            },
        )
    )
    assert len(seen) == 1
    assert len(runtime.unhandled) == 0
    assert len(runtime.sent) == 1
    assert runtime.sent[0].tag == "ack"
    assert runtime.sent[0].attrs["id"] == "MSG1"
    assert runtime.sent[0].attrs["to"] == "5511999990000@s.whatsapp.net"
    assert runtime.sent[0].attrs["class"] == "message"

    await coordinator.handle_incoming_node(
        BinaryNode(
            tag="message",
            attrs={"id": "MSG2", "from": "5511888880000@s.whatsapp.net"},
        )
    )
    assert len(seen) == 2
    assert len(runtime.sent) == 1
    assert len(runtime.unhandled) == 1

    unregister()
    await coordinator.handle_incoming_node(
        BinaryNode(
            tag="message",
            attrs={
                "id": "MSG3",
                "from": "5511999990000@s.whatsapp.net",
                "sender_pn": "5511999990000",
            },
        )
    )
    assert len(seen) == 2
    assert len(runtime.unhandled) == 2


async def test_stanza_filters_skip_success_and_failure_tags() -> None:
    runtime = _RuntimeStub()
    coordinator = _coordinator(runtime, _OfflineResumeStub())

    filter_calls = 0

    def _filter(node: BinaryNode) -> bool:
        nonlocal filter_calls
        filter_calls += 1
        return True

    coordinator.register_incoming_stanza_filter(_filter)

    await coordinator.handle_incoming_node(BinaryNode(tag="success", attrs={}))
    await coordinator.handle_incoming_node(BinaryNode(tag="failure", attrs={}))

    assert filter_calls == 0
    assert runtime.success_nodes == 1
    assert runtime.failures == 1


async def test_tracks_offline_stanzas_before_dispatching_handlers() -> None:
    runtime = _RuntimeStub()
    offline = _OfflineResumeStub()
    coordinator = _coordinator(runtime, offline)

    await coordinator.handle_incoming_node(
        BinaryNode(tag="custom", attrs={"offline": "1"})
    )

    assert offline.tracked == 1
    assert len(runtime.unhandled) == 1


async def test_emits_info_bulletin_notifications_and_offline_hooks() -> None:
    runtime = _RuntimeStub()
    offline = _OfflineResumeStub()
    coordinator = _coordinator(runtime, offline)
    node = BinaryNode(
        tag="ib",
        attrs={"id": "ib-1", "from": "s.whatsapp.net"},
        content=[
            BinaryNode(
                tag="offline_preview",
                attrs={"count": "5", "message": "3", "t": "123"},
            ),
            BinaryNode(tag="offline", attrs={"count": "5"}),
        ],
    )

    await coordinator.handle_incoming_node(node)

    assert offline.preview_counts == [5]
    assert offline.complete_calls == 1
    assert len(runtime.notifications) == 2
    assert runtime.notifications[0] == _incoming.WaIncomingNotificationEvent(
        raw_node=node,
        stanza_id="ib-1",
        chat_jid="s.whatsapp.net",
        stanza_type=None,
        offline=False,
        notification_type="ib.offline_preview",
        classification="info_bulletin",
        details={
            "count": 5,
            "message": 3,
            "receipt": None,
            "notification": None,
            "t": 123,
        },
    )
    assert runtime.notifications[1] == _incoming.WaIncomingNotificationEvent(
        raw_node=node,
        stanza_id="ib-1",
        chat_jid="s.whatsapp.net",
        stanza_type=None,
        offline=False,
        notification_type="ib.offline",
        classification="info_bulletin",
        details={
            "count": 5,
            "message": None,
            "receipt": None,
            "notification": None,
            "t": None,
        },
    )
