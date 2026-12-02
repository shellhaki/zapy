"""Inbound stanza dispatcher (mirrors ``WaIncomingNodeCoordinator``).

Routes every incoming stanza: stream-control results, stanza filters,
success/info-bulletin handling, pending-node resolution, and the registered
tag/subtype handlers (receipt, message, notification, presence, chatstate,
call, failure, error).
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

# NOTE: ``zapy._client.types`` stays the first ``zapy`` import: importing it
# completes the ``zapy._auth.types`` import cycle before the stanza-event
# modules below execute (mirrors the import order in ``zapy._client.types``).
from zapy._client import types as _client_types
from zapy._auth.types import WaSuccessPersistAttributes
from zapy._client.events import incoming as _incoming
from zapy._client.events.business import WaBusinessEvent
from zapy._client.events.chatstate import parse_chatstate_node
from zapy._client.events.dirty import WaDirtyBit
from zapy._client.events.group import WaGroupEvent
from zapy._client.events.offline import (
    WaOfflineThreadMetadataEvent,
    parse_offline_thread_metadata,
)
from zapy._client.events.picture import WaPictureEvent
from zapy._client.events.presence import parse_presence_node
from zapy._infra.log import Logger

if TYPE_CHECKING:
    from zapy._auth.types import WaAuthCredentials
from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._transport.node.helpers import (
    decode_node_content_base64_or_bytes,
    find_node_child,
    get_node_children,
    get_node_children_by_tag,
)
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int, to_error

# TEMPORARY (sibling transport layer not yet ported): verbatim ports of the
# stream-control parser from ``src/transport/stream/parse.ts``. They move to
# ``zapy._transport.stream.parse`` once that lands; the call sites already
# match the canonical shapes.
_STREAM_ERROR_TAG = "stream:error"
_XML_STREAM_END_TAG = "xmlstreamend"
_CONFLICT_TAG = "conflict"
_ACK_TAG = "ack"
_XML_NOT_WELL_FORMED_TAG = "xml-not-well-formed"
_REPLACED_TYPE = "replaced"

_WA_MESSAGE_TAGS: dict[str, str] = {"MESSAGE": "message", "RECEIPT": "receipt"}
_WA_RECEIPT_RETRY_TYPES: frozenset[str] = frozenset({"retry", "enc_rekey_retry"})


@dataclass(frozen=True, slots=True)
class WaStreamControlNodeResult:
    """Parsed stream-control stanza: xmlstreamend or one stream-error variant."""

    kind: str
    code: int | None = None
    id: str | None = None


def _parse_stream_control_node(node: BinaryNode) -> WaStreamControlNodeResult | None:
    """Parse a stream-control stanza; ``None`` for ordinary stanzas."""
    if node.tag == _XML_STREAM_END_TAG:
        return WaStreamControlNodeResult(kind="xmlstreamend")
    if node.tag != _STREAM_ERROR_TAG:
        return None
    conflict = find_node_child(node, _CONFLICT_TAG)
    if conflict is not None:
        if conflict.attrs.get("type") == _REPLACED_TYPE:
            return WaStreamControlNodeResult(kind="stream_error_replaced")
        return WaStreamControlNodeResult(kind="stream_error_device_removed")
    code = parse_optional_int(node.attrs.get("code"))
    if code is not None:
        return WaStreamControlNodeResult(kind="stream_error_code", code=code)
    ack_node = find_node_child(node, _ACK_TAG)
    if ack_node is not None:
        return WaStreamControlNodeResult(
            kind="stream_error_ack", id=ack_node.attrs.get("id")
        )
    for child in get_node_children(node):
        if child.tag == _XML_NOT_WELL_FORMED_TAG:
            return WaStreamControlNodeResult(kind="stream_error_xml_not_well_formed")
    return WaStreamControlNodeResult(kind="stream_error_other")


def _parse_companion_enc_static(
    value: str | None, on_error: Callable[[Exception], None] | None = None
) -> bytes | None:
    """Base64-decode ``companion_enc_static``; ``None`` when absent/invalid."""
    if not value:
        return None
    try:
        return decode_node_content_base64_or_bytes(
            value, "success.companion_enc_static"
        )
    except Exception as error:
        if on_error is not None and isinstance(error, Exception):
            on_error(error)
        return None


def _parse_success_persist_attributes(
    node: BinaryNode,
    on_companion_parse_error: Callable[[Exception], None] | None = None,
) -> WaSuccessPersistAttributes:
    """Split a ``<success>`` stanza into the attributes the auth layer persists."""
    return WaSuccessPersistAttributes(
        me_lid=node.attrs.get("lid"),
        me_display_name=node.attrs.get("display_name"),
        companion_enc_static=_parse_companion_enc_static(
            node.attrs.get("companion_enc_static"), on_companion_parse_error
        ),
        last_success_ts=parse_optional_int(node.attrs.get("t")),
        props_version=parse_optional_int(node.attrs.get("props")),
        ab_props_version=parse_optional_int(node.attrs.get("abprops")),
        connection_location=node.attrs.get("location"),
        account_creation_ts=parse_optional_int(node.attrs.get("creation")),
    )


def _error_message(error: object) -> str:
    """Readable message for a caught error (mirrors ``toError().message``)."""
    return str(to_error(error))


_INFO_BULLETIN_CHILD_TAGS: frozenset[str] = frozenset(
    {
        "offline",
        "offline_preview",
        "priority_offline_complete",
        "tos",
        "thread_metadata",
        "client_expiration",
    }
)

_FILTER_PROTECTED_TAGS: frozenset[str] = frozenset({WA_NODE_TAGS["SUCCESS"], "failure"})


class WaIncomingNodeRuntime(Protocol):
    """Structural runtime the dispatcher delegates every stanza effect to."""

    async def handle_stream_control_result(
        self, result: WaStreamControlNodeResult
    ) -> None: ...
    async def persist_success_attributes(
        self, attributes: WaSuccessPersistAttributes
    ) -> None: ...
    def emit_success_node(self, node: BinaryNode) -> None: ...
    def update_clock_skew_from_success(self, server_unix_seconds: int) -> None: ...
    def should_warmup_media_conn(self) -> bool: ...
    async def warmup_media_conn(self) -> None: ...
    async def persist_routing_info(self, routing_info: bytes) -> None: ...
    def try_resolve_pending_node(self, node: BinaryNode) -> bool: ...
    async def handle_generic_incoming_node(self, node: BinaryNode) -> bool: ...
    async def handle_incoming_iq_set_node(self, node: BinaryNode) -> bool: ...
    async def handle_link_code_notification_node(self, node: BinaryNode) -> bool: ...
    async def handle_companion_reg_refresh_notification_node(
        self, node: BinaryNode
    ) -> bool: ...
    async def handle_incoming_message_node(self, node: BinaryNode) -> bool: ...
    async def send_node(self, node: BinaryNode) -> None: ...
    async def handle_incoming_retry_receipt(self, node: BinaryNode) -> None: ...
    def handle_media_retry_notification(self, node: BinaryNode) -> None: ...
    async def track_outbound_receipt(self, node: BinaryNode) -> None: ...
    def emit_incoming_receipt(
        self, event: _incoming.WaIncomingReceiptEvent
    ) -> None: ...
    def emit_incoming_presence(
        self, event: _client_types.WaIncomingPresenceEvent
    ) -> None: ...
    def emit_incoming_chatstate(
        self, event: _client_types.WaIncomingChatstateEvent
    ) -> None: ...
    def emit_incoming_call(self, event: _incoming.WaIncomingCallEvent) -> None: ...
    def get_current_credentials(self) -> WaAuthCredentials | None: ...
    def emit_incoming_failure(
        self, event: _incoming.WaIncomingFailureEvent
    ) -> None: ...
    def emit_incoming_error_stanza(
        self, event: _client_types.WaIncomingErrorStanzaEvent
    ) -> None: ...
    def emit_incoming_notification(
        self, event: _incoming.WaIncomingNotificationEvent
    ) -> None: ...
    def emit_offline_thread_metadata(
        self, event: WaOfflineThreadMetadataEvent
    ) -> None: ...
    def emit_mex_notification(
        self, event: _incoming.WaMexNotificationEvent
    ) -> None: ...
    def emit_registration_code(
        self, event: _incoming.WaRegistrationCodeEvent
    ) -> None: ...
    def emit_account_takeover_notice(
        self, event: _incoming.WaAccountTakeoverNoticeEvent
    ) -> None: ...
    def emit_group_event(self, event: WaGroupEvent) -> None: ...
    def emit_business_event(self, event: WaBusinessEvent) -> None: ...
    def emit_picture_event(self, event: WaPictureEvent) -> None: ...
    def emit_unhandled_incoming_node(
        self, event: _incoming.WaIncomingUnhandledStanzaEvent
    ) -> None: ...
    async def sync_app_state(self) -> None: ...
    def stop_comms(self) -> None: ...
    async def disconnect(
        self, reason: str, is_logout: bool, code: int | None
    ) -> None: ...
    async def clear_stored_credentials(self) -> None: ...
    def parse_dirty_bits(self, nodes: list[BinaryNode]) -> list[WaDirtyBit]: ...
    async def handle_dirty_bits(self, dirty_bits: list[WaDirtyBit]) -> None: ...


class WaOfflineResumeCoordinator(Protocol):
    """Structural offline-resume surface used by the dispatcher."""

    def track_offline_stanza(self) -> None: ...
    def handle_offline_preview(self, stanza_count: int) -> None: ...
    def handle_offline_complete(self, stanza_count: int) -> None: ...
    def reset(self) -> None: ...
    @property
    def is_complete(self) -> bool: ...
    @property
    def is_resuming(self) -> bool: ...


@dataclass(frozen=True, slots=True)
class WaIncomingNodeCoordinatorOptions:
    """Dependencies for :class:`WaIncomingNodeCoordinator`."""

    logger: Logger
    runtime: WaIncomingNodeRuntime
    offline_resume: WaOfflineResumeCoordinator


@dataclass
class _HandlerEntry:
    """One registered tag/subtype handler."""

    subtype: str | None
    handler: _client_types.WaIncomingNodeHandler


class WaIncomingNodeCoordinator:
    """Dispatches every inbound stanza to stream control, filters, or handlers."""

    def __init__(self, options: WaIncomingNodeCoordinatorOptions) -> None:
        self._logger = options.logger
        self._runtime = options.runtime
        self._offline_resume = options.offline_resume
        self._node_handlers: dict[str, list[_HandlerEntry]] = {}
        self._stanza_filters: list[_client_types.WaIncomingStanzaFilter] = []
        self._register_default_incoming_handlers()
        self._media_conn_warmup_task: asyncio.Task[None] | None = None

    async def handle_incoming_node(self, node: BinaryNode) -> None:
        """Route one incoming stanza through the full dispatch pipeline."""
        self._logger.trace(
            "wa client incoming node",
            {
                "tag": node.tag,
                "id": node.attrs.get("id"),
                "type": node.attrs.get("type"),
            },
        )
        if "offline" in node.attrs:
            self._offline_resume.track_offline_stanza()
        stream_control_result = _parse_stream_control_node(node)
        if stream_control_result is not None:
            await self._runtime.handle_stream_control_result(stream_control_result)
            return
        if await self._apply_stanza_filters(node):
            return
        if await self._handle_success_node(node):
            return
        if await self._handle_info_bulletin_node(node):
            return
        if await self._dispatch_incoming_node(node):
            return
        self._runtime.emit_unhandled_incoming_node(
            _incoming.create_unhandled_incoming_node_event(node)
        )

    def register_incoming_stanza_filter(
        self, filter: _client_types.WaIncomingStanzaFilter
    ) -> Callable[[], None]:
        """Add a stanza filter; returns an unregister closure."""
        self._stanza_filters.append(filter)

        def _unregister() -> None:
            try:
                self._stanza_filters.remove(filter)
            except ValueError:
                pass

        return _unregister

    async def _apply_stanza_filters(self, node: BinaryNode) -> bool:
        if len(self._stanza_filters) == 0 or node.tag in _FILTER_PROTECTED_TAGS:
            return False
        filter_logger = self._logger.child(
            {"tag": node.tag, "id": node.attrs.get("id")}
        )
        for stanza_filter in self._stanza_filters:
            try:
                verdict = stanza_filter(node)
                if inspect.isawaitable(verdict):
                    verdict = await verdict
            except Exception as error:
                filter_logger.warn(
                    "incoming stanza filter threw", {"message": _error_message(error)}
                )
                continue
            if not verdict:
                continue
            filter_logger.trace(
                "incoming stanza dropped by filter",
                {"type": node.attrs.get("type"), "from": node.attrs.get("from")},
            )
            ack = _incoming.build_inbound_ack(node)
            if ack is not None:
                await _incoming.send_safe_ack(
                    self._logger, self._runtime.send_node, ack
                )
            return True
        return False

    def register_incoming_handler(
        self, registration: _client_types.WaIncomingNodeHandlerRegistration
    ) -> Callable[[], None]:
        """Register a tag/subtype handler; returns an unregister closure."""
        entries = self._node_handlers.get(registration.tag)
        entry = _HandlerEntry(
            subtype=registration.subtype, handler=registration.handler
        )
        if entries is None:
            self._node_handlers[registration.tag] = [entry]
        elif registration.prepend:
            entries.insert(0, entry)
        else:
            entries.append(entry)

        def _unregister() -> None:
            self.unregister_incoming_handler(registration)

        return _unregister

    def unregister_incoming_handler(
        self, registration: _client_types.WaIncomingNodeHandlerRegistration
    ) -> bool:
        """Remove a registered handler; ``False`` when it was not registered."""
        entries = self._node_handlers.get(registration.tag)
        if not entries:
            return False
        for index, entry in enumerate(entries):
            if (
                entry.subtype == registration.subtype
                and entry.handler == registration.handler
            ):
                del entries[index]
                if len(entries) == 0:
                    del self._node_handlers[registration.tag]
                return True
        return False

    async def _dispatch_incoming_node(self, node: BinaryNode) -> bool:
        entries = self._node_handlers.get(node.tag)
        node_subtype = node.attrs.get("type")
        if node.tag == _WA_MESSAGE_TAGS["RECEIPT"]:
            if entries:
                for entry in entries:
                    if entry.subtype is not None and entry.subtype != node_subtype:
                        continue
                    if await entry.handler(node):
                        if not self._is_retry_receipt_type(node_subtype):
                            self._runtime.try_resolve_pending_node(node)
                        return True
            return self._runtime.try_resolve_pending_node(node)
        if self._runtime.try_resolve_pending_node(node):
            return True
        if await self._runtime.handle_generic_incoming_node(node):
            return True
        if not entries:
            return False
        for entry in entries:
            if entry.subtype is not None and entry.subtype != node_subtype:
                continue
            if await entry.handler(node):
                return True
        return False

    def _is_retry_receipt_type(self, type_: str | None) -> bool:
        return type_ in _WA_RECEIPT_RETRY_TYPES

    def _register_default_incoming_handlers(self) -> None:
        runtime = self._runtime
        logger = self._logger
        self.register_incoming_handler(
            _client_types.WaIncomingNodeHandlerRegistration(
                tag=WA_NODE_TAGS["IQ"],
                subtype="set",
                handler=runtime.handle_incoming_iq_set_node,
            )
        )
        self.register_incoming_handler(
            _client_types.WaIncomingNodeHandlerRegistration(
                tag=WA_NODE_TAGS["NOTIFICATION"],
                handler=runtime.handle_link_code_notification_node,
            )
        )
        self.register_incoming_handler(
            _client_types.WaIncomingNodeHandlerRegistration(
                tag=WA_NODE_TAGS["NOTIFICATION"],
                subtype="companion_reg_refresh",
                handler=runtime.handle_companion_reg_refresh_notification_node,
            )
        )
        self.register_incoming_handler(
            _client_types.WaIncomingNodeHandlerRegistration(
                tag=WA_NODE_TAGS["NOTIFICATION"],
                subtype="w:gp2",
                handler=_incoming.create_incoming_group_notification_handler(
                    _incoming.IncomingGroupNotificationHandlerOptions(
                        logger=logger,
                        send_node=runtime.send_node,
                        emit_group_event=runtime.emit_group_event,
                        emit_unhandled_stanza=runtime.emit_unhandled_incoming_node,
                    )
                ),
            )
        )
        self.register_incoming_handler(
            _client_types.WaIncomingNodeHandlerRegistration(
                tag=WA_NODE_TAGS["NOTIFICATION"],
                subtype="business",
                handler=_incoming.create_incoming_business_notification_handler(
                    _incoming.IncomingBusinessNotificationHandlerOptions(
                        logger=logger,
                        send_node=runtime.send_node,
                        emit_business_event=runtime.emit_business_event,
                        emit_unhandled_stanza=runtime.emit_unhandled_incoming_node,
                    )
                ),
            )
        )
        self.register_incoming_handler(
            _client_types.WaIncomingNodeHandlerRegistration(
                tag=WA_NODE_TAGS["NOTIFICATION"],
                subtype="picture",
                handler=_incoming.create_incoming_picture_notification_handler(
                    _incoming.IncomingPictureNotificationHandlerOptions(
                        logger=logger,
                        send_node=runtime.send_node,
                        emit_picture_event=runtime.emit_picture_event,
                        emit_unhandled_stanza=runtime.emit_unhandled_incoming_node,
                    )
                ),
            )
        )
        self.register_incoming_handler(
            _client_types.WaIncomingNodeHandlerRegistration(
                tag=WA_NODE_TAGS["NOTIFICATION"],
                subtype="registration",
                handler=_incoming.create_incoming_registration_notification_handler(
                    _incoming.IncomingRegistrationNotificationHandlerOptions(
                        logger=logger,
                        send_node=runtime.send_node,
                        emit_registration_code=runtime.emit_registration_code,
                        emit_account_takeover_notice=(
                            runtime.emit_account_takeover_notice
                        ),
                    )
                ),
            )
        )
        self.register_incoming_handler(
            _client_types.WaIncomingNodeHandlerRegistration(
                tag=WA_NODE_TAGS["NOTIFICATION"],
                handler=_incoming.create_incoming_notification_handler(
                    _incoming.IncomingNotificationHandlerOptions(
                        logger=logger,
                        send_node=runtime.send_node,
                        emit_incoming_notification=(runtime.emit_incoming_notification),
                        emit_mex_notification=runtime.emit_mex_notification,
                        emit_unhandled_stanza=runtime.emit_unhandled_incoming_node,
                        sync_app_state=runtime.sync_app_state,
                        handle_media_retry_notification=(
                            runtime.handle_media_retry_notification
                        ),
                    )
                ),
            )
        )
        self.register_incoming_handler(
            _client_types.WaIncomingNodeHandlerRegistration(
                tag=_WA_MESSAGE_TAGS["MESSAGE"],
                handler=runtime.handle_incoming_message_node,
            )
        )
        self.register_incoming_handler(
            _client_types.WaIncomingNodeHandlerRegistration(
                tag=_WA_MESSAGE_TAGS["RECEIPT"],
                handler=_incoming.create_incoming_receipt_handler(
                    _incoming.IncomingReceiptHandlerOptions(
                        logger=logger,
                        send_node=runtime.send_node,
                        handle_incoming_retry_receipt=(
                            runtime.handle_incoming_retry_receipt
                        ),
                        track_outbound_receipt=runtime.track_outbound_receipt,
                        emit_incoming_receipt=runtime.emit_incoming_receipt,
                    )
                ),
            )
        )

        async def _presence_handler(node: BinaryNode) -> bool:
            parsed = parse_presence_node(node)
            runtime.emit_incoming_presence(
                _client_types.WaIncomingPresenceEvent(
                    raw_node=node,
                    stanza_id=node.attrs.get("id"),
                    chat_jid=node.attrs.get("from"),
                    stanza_type=node.attrs.get("type"),
                    offline="offline" in node.attrs,
                    type=parsed.type,
                    last_seen=parsed.last_seen,
                    group_online_count=parsed.group_online_count,
                )
            )
            return True

        self.register_incoming_handler(
            _client_types.WaIncomingNodeHandlerRegistration(
                tag=WA_NODE_TAGS["PRESENCE"], handler=_presence_handler
            )
        )

        async def _chatstate_handler(node: BinaryNode) -> bool:
            parsed = parse_chatstate_node(node)
            if parsed is None:
                return False
            runtime.emit_incoming_chatstate(
                _client_types.WaIncomingChatstateEvent(
                    raw_node=node,
                    stanza_id=node.attrs.get("id"),
                    chat_jid=node.attrs.get("from"),
                    stanza_type=node.attrs.get("type"),
                    offline="offline" in node.attrs,
                    state=parsed.state,
                    media=parsed.media,
                    participant_jid=parsed.participant_jid,
                )
            )
            return True

        self.register_incoming_handler(
            _client_types.WaIncomingNodeHandlerRegistration(
                tag=WA_NODE_TAGS["CHATSTATE"], handler=_chatstate_handler
            )
        )
        self.register_incoming_handler(
            _client_types.WaIncomingNodeHandlerRegistration(
                tag=WA_NODE_TAGS["CALL"],
                handler=_incoming.create_incoming_call_handler(
                    _incoming.IncomingCallHandlerOptions(
                        logger=logger,
                        send_node=runtime.send_node,
                        emit_incoming_call=runtime.emit_incoming_call,
                        get_current_credentials=runtime.get_current_credentials,
                    )
                ),
            )
        )
        self.register_incoming_handler(
            _client_types.WaIncomingNodeHandlerRegistration(
                tag="failure",
                handler=_incoming.create_incoming_failure_handler(
                    _incoming.IncomingFailureHandlerOptions(
                        logger=logger,
                        emit_incoming_failure=runtime.emit_incoming_failure,
                        stop_comms=runtime.stop_comms,
                        disconnect=runtime.disconnect,
                        clear_stored_credentials=runtime.clear_stored_credentials,
                    )
                ),
            )
        )

        async def _error_handler(node: BinaryNode) -> bool:
            runtime.emit_incoming_error_stanza(
                _client_types.WaIncomingErrorStanzaEvent(
                    raw_node=node,
                    stanza_id=node.attrs.get("id"),
                    chat_jid=node.attrs.get("from"),
                    stanza_type=node.attrs.get("type"),
                    offline="offline" in node.attrs,
                    code=parse_optional_int(node.attrs.get("code")),
                    text=node.attrs.get("text"),
                )
            )
            return True

        self.register_incoming_handler(
            _client_types.WaIncomingNodeHandlerRegistration(
                tag=WA_NODE_TAGS["ERROR"], handler=_error_handler
            )
        )

    async def _handle_success_node(self, node: BinaryNode) -> bool:
        if node.tag != WA_NODE_TAGS["SUCCESS"]:
            return False

        def _on_companion_error(error: Exception) -> None:
            self._logger.warn(
                "invalid companion_enc_static in success node",
                {"message": _error_message(error)},
            )

        persist_attributes = _parse_success_persist_attributes(
            node, _on_companion_error
        )
        self._logger.info(
            "received success node",
            {
                "t": node.attrs.get("t"),
                "props": node.attrs.get("props"),
                "abprops": node.attrs.get("abprops"),
                "location": node.attrs.get("location"),
                "hasCompanionEncStatic": (
                    persist_attributes.companion_enc_static is not None
                ),
                "meLid": persist_attributes.me_lid,
                "meDisplayName": persist_attributes.me_display_name,
            },
        )
        self._runtime.emit_success_node(node)
        if persist_attributes.last_success_ts is not None:
            self._runtime.update_clock_skew_from_success(
                persist_attributes.last_success_ts
            )
        await self._runtime.persist_success_attributes(persist_attributes)
        self._schedule_media_conn_warmup()
        return True

    def _schedule_media_conn_warmup(self) -> None:
        if (
            self._media_conn_warmup_task is not None
            and not self._media_conn_warmup_task.done()
        ):
            return

        async def _warmup() -> None:
            try:
                if not self._runtime.should_warmup_media_conn():
                    return
                await self._runtime.warmup_media_conn()
                self._logger.debug("post-login media_conn warmup completed")
            except Exception as error:
                self._logger.warn(
                    "post-login media_conn warmup failed",
                    {"message": _error_message(error)},
                )
            finally:
                self._media_conn_warmup_task = None

        self._media_conn_warmup_task = asyncio.ensure_future(_warmup())

    async def _handle_info_bulletin_node(self, node: BinaryNode) -> bool:
        if node.tag != WA_NODE_TAGS["INFO_BULLETIN"]:
            return False
        handled = False
        for child in get_node_children(node):
            if child.tag in _INFO_BULLETIN_CHILD_TAGS:
                self._runtime.emit_incoming_notification(
                    _incoming.create_info_bulletin_notification_event(
                        node,
                        child.tag,
                        {
                            "count": parse_optional_int(child.attrs.get("count")),
                            "message": parse_optional_int(child.attrs.get("message")),
                            "receipt": parse_optional_int(child.attrs.get("receipt")),
                            "notification": parse_optional_int(
                                child.attrs.get("notification")
                            ),
                            "t": parse_optional_int(child.attrs.get("t")),
                        },
                    )
                )
                if child.tag == "offline_preview":
                    self._offline_resume.handle_offline_preview(
                        parse_optional_int(child.attrs.get("count")) or 0
                    )
                if child.tag == "offline":
                    self._offline_resume.handle_offline_complete(
                        parse_optional_int(child.attrs.get("count")) or 0
                    )
                if child.tag == "thread_metadata":
                    self._runtime.emit_offline_thread_metadata(
                        parse_offline_thread_metadata(child)
                    )
                handled = True
        edge_routing = find_node_child(node, WA_NODE_TAGS["EDGE_ROUTING"])
        if edge_routing is not None:
            routing_info_node = find_node_child(
                edge_routing, WA_NODE_TAGS["ROUTING_INFO"]
            )
            if routing_info_node is not None:
                try:
                    routing_info = decode_node_content_base64_or_bytes(
                        routing_info_node.content,
                        f"ib.{WA_NODE_TAGS['EDGE_ROUTING']}."
                        f"{WA_NODE_TAGS['ROUTING_INFO']}",
                    )
                    await self._runtime.persist_routing_info(routing_info)
                    self._logger.debug(
                        "updated routing info from info bulletin",
                        {"byteLength": len(routing_info)},
                    )
                except Exception as error:
                    self._logger.warn(
                        "failed to process routing info from info bulletin",
                        {"message": _error_message(error)},
                    )
            handled = True
        dirty_nodes = get_node_children_by_tag(node, WA_NODE_TAGS["DIRTY"])
        dirty_bits = self._runtime.parse_dirty_bits(dirty_nodes)
        if len(dirty_bits) > 0:
            asyncio.ensure_future(self._sync_dirty_bits(dirty_bits))
            handled = True
        return handled

    async def _sync_dirty_bits(self, dirty_bits: list[WaDirtyBit]) -> None:
        try:
            await self._runtime.handle_dirty_bits(dirty_bits)
        except Exception as error:
            self._logger.warn(
                "dirty bits sync failed", {"message": _error_message(error)}
            )


__all__ = [
    "WaIncomingNodeCoordinator",
    "WaIncomingNodeCoordinatorOptions",
    "WaIncomingNodeRuntime",
    "WaOfflineResumeCoordinator",
    "WaStreamControlNodeResult",
]
