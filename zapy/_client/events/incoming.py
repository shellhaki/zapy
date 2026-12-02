"""Inbound stanza dispatch: acks, receipts, failures, notifications, calls.

Mirrors ``src/client/events/incoming.ts``: the ``buildInboundAck`` /
``createIncomingBaseEvent`` / ``sendSafeAck`` helpers, the
``createUnhandledIncomingNodeEvent`` / ``createInfoBulletinNotificationEvent``
factories, and one ``create*Handler`` per stanza family. Handlers emit typed
events through caller-supplied callbacks and always ack the stanza.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol, TypeVar

from zapy._client.events.business import (
    WaBusinessEvent,
    parse_business_notification_events,
)
from zapy._client.events.call import CALL_RECEIPT_PAYLOAD_TAGS, parse_call_node
from zapy._client.events.group import WaGroupEvent, parse_group_notification_events
from zapy._client.events.mex_notification import (
    WaMexNotificationParsed,
    parse_mex_notification,
)
from zapy._client.events.picture import (
    WaPictureEvent,
    parse_picture_notification_events,
)
from zapy._client.events.receipt import extract_receipt_ids
from zapy._client.events.registration import (
    ParsedAccountTakeoverNotice,
    ParsedRegistrationCode,
    parse_registration_notification,
)
from zapy._client.events.username import normalize_username
from zapy._infra.log import Logger
from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._protocol.notification import WA_NOTIFICATION_TYPES
from zapy._transport.node.builders.global_ import build_ack_node
from zapy._transport.node.helpers import (
    get_first_node_child,
    get_node_children_non_empty_attr_values_by_tag,
)
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int, to_error

if TYPE_CHECKING:
    from zapy._auth.types import WaAuthCredentials


def _error_message(error: object) -> str:
    normalized = to_error(error)
    message = getattr(normalized, "message", None)
    return message if isinstance(message, str) else str(normalized)


SendNode = Callable[[BinaryNode], Awaitable[None]]

# Mirrors ``WA_MESSAGE_TAGS`` in ``src/protocol/message.ts``.
_MESSAGE_TAG = "message"
_RECEIPT_TAG = "receipt"
_ACK_TAG = "ack"

# Mirrors ``WA_MESSAGE_TYPES`` in ``src/protocol/message.ts`` (values only).
_ACK_CLASS_MESSAGE = "message"
_ACK_CLASS_CALL = "call"
_RECEIPT_TYPE_RETRY = "retry"
_RECEIPT_TYPE_ENC_REKEY_RETRY = "enc_rekey_retry"
_RECEIPT_TYPE_PEER = "peer_msg"
_RECEIPT_TYPE_SENDER = "sender"
_RECEIPT_TYPE_HISTORY_SYNC = "hist_sync"
_RECEIPT_TYPE_SERVER_ERROR = "server-error"
_RECEIPT_TYPE_DELIVERY = "delivery"
_RECEIPT_TYPE_READ = "read"
_RECEIPT_TYPE_READ_SELF = "read-self"
_RECEIPT_TYPE_PLAYED = "played"
_RECEIPT_TYPE_PLAYED_SELF = "played-self"
_RECEIPT_TYPE_INACTIVE = "inactive"
_RECEIPT_TYPE_VIEW = "view"

# Mirrors ``WA_DISCONNECT_REASONS`` in ``src/protocol/stream.ts``. The shared
# stream table lands with the protocol layer; values copied verbatim.
DISCONNECT_CLIENT_DISCONNECTED = "client_disconnected"
DISCONNECT_COMMS_STOPPED = "comms_stopped"
DISCONNECT_STREAM_ERROR_REPLACED = "stream_error_replaced"
DISCONNECT_STREAM_ERROR_DEVICE_REMOVED = "stream_error_device_removed"
DISCONNECT_STREAM_ERROR_ACK = "stream_error_ack"
DISCONNECT_STREAM_ERROR_XML_NOT_WELL_FORMED = "stream_error_xml_not_well_formed"
DISCONNECT_STREAM_ERROR_OTHER = "stream_error_other"
DISCONNECT_STREAM_ERROR_FORCE_LOGIN = "stream_error_force_login"
DISCONNECT_STREAM_ERROR_FORCE_LOGOUT = "stream_error_force_logout"
DISCONNECT_FAILURE_LOCKED = "failure_locked"
DISCONNECT_FAILURE_NOT_AUTHORIZED = "failure_not_authorized"
DISCONNECT_FAILURE_BANNED = "failure_banned"
DISCONNECT_FAILURE_CLIENT_TOO_OLD = "failure_client_too_old"
DISCONNECT_FAILURE_BAD_USER_AGENT = "failure_bad_user_agent"
DISCONNECT_FAILURE_SERVICE_UNAVAILABLE = "failure_service_unavailable"

WaDisconnectReason = str
WaConnectionCode = int

_FAILURE_REASON_TO_DISCONNECT: dict[int, str] = {
    401: DISCONNECT_FAILURE_NOT_AUTHORIZED,
    403: DISCONNECT_FAILURE_LOCKED,
    406: DISCONNECT_FAILURE_BANNED,
    405: DISCONNECT_FAILURE_CLIENT_TOO_OLD,
    409: DISCONNECT_FAILURE_BAD_USER_AGENT,
    503: DISCONNECT_FAILURE_SERVICE_UNAVAILABLE,
}
_LOGOUT_FAILURE_REASONS = frozenset({401, 403, 406})
_DISCONNECT_FAILURE_REASONS = frozenset({405, 409, 503})

_CORE_NOTIFICATION_TYPES = frozenset(
    {
        "server_sync",
        "contacts",
        "devices",
        "disappearing_mode",
        "mediaretry",
        "encrypt",
        "server",
        "status",
        "account_sync",
        "privacy_token",
        "newsletter",
        "w:growth",
        "registration",
        "mex",
    }
)
_OUT_OF_SCOPE_NOTIFICATION_TYPES = frozenset({"pay", "psa", "waffle", "hosted"})
_NOTIFICATION_TYPES_WITH_PARTICIPANT_ACK = frozenset({"mediaretry", "psa"})
_NOTIFICATION_TYPES_WITHOUT_TYPE_ACK = frozenset({"encrypt", "devices"})
_RECEIPT_RETRY_TYPES = frozenset({_RECEIPT_TYPE_RETRY, _RECEIPT_TYPE_ENC_REKEY_RETRY})
_INTERNAL_ONLY_RECEIPT_TYPES = frozenset(
    {
        _RECEIPT_TYPE_RETRY,
        _RECEIPT_TYPE_ENC_REKEY_RETRY,
        _RECEIPT_TYPE_PEER,
        _RECEIPT_TYPE_SENDER,
        _RECEIPT_TYPE_HISTORY_SYNC,
        _RECEIPT_TYPE_SERVER_ERROR,
    }
)


def _server_of(jid: str) -> str:
    return jid.rsplit("@", 1)[-1] if "@" in jid else ""


def _is_lid_jid(jid: str) -> bool:
    return _server_of(jid) == _defaults.LID_SERVER


def _to_user_jid(jid: str) -> str:
    at_index = jid.find("@")
    if at_index == -1:
        return jid
    user = jid[:at_index]
    server = jid[at_index + 1 :]
    colon_index = user.find(":")
    if colon_index != -1:
        user = user[:colon_index]
    return f"{user}@{server}"


def _normalize_device_jid(jid: str) -> str:
    at_index = jid.find("@")
    if at_index == -1:
        return jid
    user = jid[:at_index]
    server = jid[at_index + 1 :]
    if ":" not in user:
        return f"{user}@{server}"
    head, device = user.split(":", 1)
    if not device:
        return f"{head}@{server}"
    return f"{head}:{device}@{server}"


@dataclass(frozen=True, slots=True)
class WaIncomingBaseEvent:
    """The raw stanza plus its addressing envelope; every inbound event extends this."""

    raw_node: BinaryNode
    stanza_id: str | None = None
    chat_jid: str | None = None
    stanza_type: str | None = None
    offline: bool = False


@dataclass(frozen=True, slots=True)
class WaIncomingReceiptEvent(WaIncomingBaseEvent):
    """A delivery/read/played receipt, with every id it acknowledges."""

    status: str = "delivered"
    from_self_device: bool = False
    participant_jid: str | None = None
    participant_username: str | None = None
    recipient_jid: str | None = None
    message_ids: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class WaIncomingFailureEvent(WaIncomingBaseEvent):
    """A stream ``<failure>`` stanza; specific reasons trigger logout/disconnect."""

    failure_reason: int | None = None
    failure_code: int | None = None
    failure_message: str | None = None
    failure_url: str | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingNotificationEvent(WaIncomingBaseEvent):
    """Debug mirror fired for every notification, plus routing metadata."""

    notification_type: str | None = None
    classification: str | None = None
    details: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingCallEvent(WaIncomingBaseEvent):
    """A ``<call>`` stanza with its typed payload discriminator and metadata."""

    type: str = "unknown"
    is_video: bool = False
    payload_tag: str | None = None
    call_id: str | None = None
    call_creator_jid: str | None = None
    sender_lid_jid: str | None = None
    caller_pn_jid: str | None = None
    group_jid: str | None = None
    caller_username: str | None = None
    caller_country_code: str | None = None
    caller_push_name: str | None = None
    peer_platform: str | None = None
    peer_app_version: str | None = None
    timestamp_seconds: int | None = None
    end_timestamp_seconds: int | None = None
    silence_reason: str | None = None
    group_info: Any = None


@dataclass(frozen=True, slots=True)
class WaIncomingUnhandledStanzaEvent(WaIncomingBaseEvent):
    """Fired when the dispatcher has no typed handler for a stanza."""

    reason: str = ""


@dataclass(frozen=True, slots=True)
class WaRegistrationCodeEvent(WaIncomingBaseEvent):
    """A ``wa_old_registration`` code to confirm on the primary device."""

    code: str = ""
    expiry_timestamp_ms: int = 0
    from_device_id: str = ""


@dataclass(frozen=True, slots=True)
class WaAccountTakeoverNoticeEvent(WaIncomingBaseEvent):
    """A ``device_logout`` notice: another device is taking over the account."""

    server_token: str = ""
    attempt_timestamp_ms: int = 0
    new_device_name: str | None = None
    new_device_platform: str | None = None
    new_device_app_version: str | None = None


@dataclass(frozen=True, slots=True)
class WaMexNotificationEvent(WaIncomingBaseEvent):
    """A MEX notification with its operation-specific normalized payload."""

    kind: str = "unknown"
    operation_name: str = ""
    errors: list[Any] = field(default_factory=list)
    data: Any = None
    username: str | None = None
    lid_jid: str | None = None
    display_name: str | None = None
    contact_hash: str | None = None
    own_lid_jid: str | None = None
    state: str | None = None
    pin: str | None = None
    jid: str | None = None
    text: str | None = None
    emoji: str | None = None
    ephemeral_duration_sec: float | None = None
    last_update_time: float | None = None
    old_lid_jid: str | None = None
    new_lid_jid: str | None = None
    capping_status: str | None = None
    ote_status: str | None = None
    mv_status: str | None = None
    total_quota: float | None = None
    used_quota: float | None = None
    cycle_start_timestamp: float | None = None
    cycle_end_timestamp: float | None = None
    server_sent_timestamp: float | None = None


def create_incoming_base_event(node: BinaryNode) -> WaIncomingBaseEvent:
    """The raw stanza plus its addressing envelope."""
    return WaIncomingBaseEvent(
        raw_node=node,
        stanza_id=node.attrs.get("id"),
        chat_jid=node.attrs.get("from"),
        stanza_type=node.attrs.get("type"),
        offline="offline" in node.attrs,
    )


def create_unhandled_incoming_node_event(
    node: BinaryNode, reason: str | None = None
) -> WaIncomingUnhandledStanzaEvent:
    """An unhandled-stanza event defaulting to ``unhandled.<tag>``."""
    return WaIncomingUnhandledStanzaEvent(
        raw_node=node,
        stanza_id=node.attrs.get("id"),
        chat_jid=node.attrs.get("from"),
        stanza_type=node.attrs.get("type"),
        offline="offline" in node.attrs,
        reason=reason if reason is not None else f"unhandled.{node.tag}",
    )


def create_info_bulletin_notification_event(
    node: BinaryNode, type: str, details: dict[str, Any] | None = None
) -> WaIncomingNotificationEvent:
    """Debug mirror for info-bulletin (``ib``) notifications."""
    base = create_incoming_base_event(node)
    return WaIncomingNotificationEvent(
        raw_node=base.raw_node,
        stanza_id=base.stanza_id,
        chat_jid=base.chat_jid,
        stanza_type=base.stanza_type,
        offline=base.offline,
        notification_type=f"ib.{type}",
        classification="info_bulletin",
        details=details,
    )


def _build_message_ack(node: BinaryNode, stanza_id: str, to: str) -> BinaryNode:
    # Mirrors the ``message`` branch of ``buildAckNode`` in builders/global.ts.
    attrs: dict[str, str] = {"id": stanza_id, "to": to, "class": _ACK_CLASS_MESSAGE}
    stanza_type = node.attrs.get("type")
    if stanza_type:
        attrs["type"] = stanza_type
    participant = node.attrs.get("participant")
    if participant:
        attrs["participant"] = participant
    return BinaryNode(tag=_ACK_TAG, attrs=attrs)


def _build_receipt_ack(
    node: BinaryNode, *, retry_type: bool = False, include_participant: bool = True
) -> BinaryNode:
    # Mirrors the ``receipt`` branch of ``buildAckNode`` in builders/global.ts.
    attrs: dict[str, str] = {"class": _RECEIPT_TAG}
    type_attr = node.attrs.get("type")
    if retry_type:
        attrs["type"] = type_attr or _RECEIPT_TYPE_RETRY
    elif type_attr:
        attrs["type"] = type_attr
    stanza_id = node.attrs.get("id")
    if stanza_id:
        attrs["id"] = stanza_id
    from_jid = node.attrs.get("from")
    if from_jid:
        attrs["to"] = from_jid
    participant = node.attrs.get("participant")
    if retry_type:
        if participant:
            attrs["participant"] = participant
    elif (
        include_participant
        and participant
        and (not from_jid or participant != from_jid)
    ):
        attrs["participant"] = participant
    return BinaryNode(tag=_ACK_TAG, attrs=attrs)


def _build_custom_ack(
    *,
    ack_class: str,
    to: str,
    stanza_id: str | None = None,
    type: str | None = None,
    content: list[BinaryNode] | None = None,
) -> BinaryNode:
    # Mirrors the ``custom`` branch of ``buildAckNode`` in builders/global.ts.
    attrs: dict[str, str] = {"class": ack_class, "to": to}
    if stanza_id:
        attrs["id"] = stanza_id
    if type:
        attrs["type"] = type
    return BinaryNode(tag=_ACK_TAG, attrs=attrs, content=content)


def _build_custom_receipt(
    attrs: dict[str, str], content: list[BinaryNode] | None = None
) -> BinaryNode:
    # Mirrors the ``custom`` branch of ``buildReceiptNode`` in builders/global.ts.
    return BinaryNode(tag=_RECEIPT_TAG, attrs=dict(attrs), content=content)


def build_inbound_ack(node: BinaryNode) -> BinaryNode | None:
    """Build the inbound ack for ``message``/``receipt``/``notification`` tags.

    Returns ``None`` for other tags or when required attrs are missing.
    """
    if node.tag == _MESSAGE_TAG:
        stanza_id = node.attrs.get("id")
        from_jid = node.attrs.get("from")
        if not stanza_id or not from_jid:
            return None
        return _build_message_ack(node, stanza_id, from_jid)
    if node.tag == _RECEIPT_TAG:
        if not node.attrs.get("id") or not node.attrs.get("from"):
            return None
        receipt_type = node.attrs.get("type")
        if receipt_type and receipt_type in _RECEIPT_RETRY_TYPES:
            return _build_receipt_ack(node, retry_type=True)
        return _build_receipt_ack(
            node,
            include_participant=receipt_type != _RECEIPT_TYPE_SERVER_ERROR,
        )
    if node.tag == WA_NODE_TAGS["NOTIFICATION"]:
        stanza_type = node.attrs.get("type") or ""
        return build_ack_node(
            kind="notification",
            node=node,
            include_participant=(
                stanza_type == WA_NOTIFICATION_TYPES["GROUP"]
                or stanza_type in _NOTIFICATION_TYPES_WITH_PARTICIPANT_ACK
            ),
            include_type=stanza_type not in _NOTIFICATION_TYPES_WITHOUT_TYPE_ACK,
        )
    return None


async def send_safe_ack(logger: Logger, send_node: SendNode, node: BinaryNode) -> None:
    """Send an ack node, logging instead of throwing on transport errors."""
    try:
        await send_node(node)
    except Exception as error:
        logger.warn(
            "failed to send inbound ack",
            {
                "tag": node.tag,
                "class": node.attrs.get("class"),
                "type": node.attrs.get("type"),
                "id": node.attrs.get("id"),
                "message": _error_message(error),
            },
        )


def _classify_notification_type(notification_type: str) -> str:
    if notification_type in _CORE_NOTIFICATION_TYPES:
        return "core"
    if notification_type in _OUT_OF_SCOPE_NOTIFICATION_TYPES:
        return "out_of_scope"
    return "unknown"


def _map_receipt_status(type_: str | None) -> tuple[str, bool] | None:
    if type_ is None or type_ == _RECEIPT_TYPE_DELIVERY:
        return ("delivered", False)
    if type_ == _RECEIPT_TYPE_READ:
        return ("read", False)
    if type_ == _RECEIPT_TYPE_READ_SELF:
        return ("read", True)
    if type_ == _RECEIPT_TYPE_PLAYED:
        return ("played", False)
    if type_ == _RECEIPT_TYPE_PLAYED_SELF:
        return ("played", True)
    if type_ == _RECEIPT_TYPE_INACTIVE:
        return ("inactive", False)
    return None


@dataclass(frozen=True, slots=True)
class IncomingReceiptHandlerOptions:
    """Options for :func:`create_incoming_receipt_handler`."""

    logger: Logger
    send_node: SendNode
    emit_incoming_receipt: Callable[[WaIncomingReceiptEvent], None]
    handle_incoming_retry_receipt: Callable[[BinaryNode], Awaitable[None]] | None = None
    track_outbound_receipt: Callable[[BinaryNode], Awaitable[None]] | None = None


def create_incoming_receipt_handler(
    options: IncomingReceiptHandlerOptions,
) -> Callable[[BinaryNode], Awaitable[bool]]:
    """Handle inbound ``<receipt>`` stanzas: emit, track, ack, retry-route."""

    async def handle(node: BinaryNode) -> bool:
        if not node.attrs.get("id") or not node.attrs.get("from"):
            options.logger.warn(
                "incoming receipt missing required attrs for ack",
                {
                    "hasFrom": node.attrs.get("from") is not None,
                    "hasId": node.attrs.get("id") is not None,
                    "type": node.attrs.get("type"),
                },
            )
            return True
        mapped = _map_receipt_status(node.attrs.get("type"))
        if mapped is not None:
            status, from_self_device = mapped
            participant_username = node.attrs.get("participant_username")
            options.emit_incoming_receipt(
                WaIncomingReceiptEvent(
                    raw_node=node,
                    stanza_id=node.attrs.get("id"),
                    chat_jid=node.attrs.get("from"),
                    stanza_type=node.attrs.get("type"),
                    offline="offline" in node.attrs,
                    status=status,
                    from_self_device=from_self_device,
                    participant_jid=node.attrs.get("participant"),
                    participant_username=normalize_username(participant_username)
                    if participant_username is not None
                    else None,
                    recipient_jid=node.attrs.get("recipient"),
                    message_ids=extract_receipt_ids(node),
                )
            )
        elif (
            node.attrs.get("type")
            and node.attrs.get("type") not in _INTERNAL_ONLY_RECEIPT_TYPES
        ):
            options.logger.warn(
                "unrecognized receipt type suppressed",
                {
                    "id": node.attrs.get("id"),
                    "from": node.attrs.get("from"),
                    "type": node.attrs.get("type"),
                },
            )
        try:
            if options.track_outbound_receipt is not None:
                await options.track_outbound_receipt(node)
        except Exception as error:
            options.logger.warn(
                "failed to track outbound message receipt state",
                {
                    "id": node.attrs.get("id"),
                    "from": node.attrs.get("from"),
                    "type": node.attrs.get("type"),
                    "message": _error_message(error),
                },
            )
        receipt_type = node.attrs.get("type")
        if receipt_type in _RECEIPT_RETRY_TYPES:
            if options.handle_incoming_retry_receipt is not None:
                await options.handle_incoming_retry_receipt(node)
            else:
                ack = build_inbound_ack(node)
                if ack is not None:
                    await send_safe_ack(options.logger, options.send_node, ack)
            return True
        ack = build_inbound_ack(node)
        if ack is not None:
            await send_safe_ack(options.logger, options.send_node, ack)
        return True

    return handle


@dataclass(frozen=True, slots=True)
class IncomingFailureHandlerOptions:
    """Options for :func:`create_incoming_failure_handler`."""

    logger: Logger
    emit_incoming_failure: Callable[[WaIncomingFailureEvent], None]
    stop_comms: Callable[[], None]
    disconnect: Callable[
        [WaDisconnectReason, bool, WaConnectionCode | None], Awaitable[None]
    ]
    clear_stored_credentials: Callable[[], Awaitable[None]]


def create_incoming_failure_handler(
    options: IncomingFailureHandlerOptions,
) -> Callable[[BinaryNode], Awaitable[bool]]:
    """Handle stream ``<failure>`` stanzas: emit, then logout/disconnect per reason."""

    async def handle(node: BinaryNode) -> bool:
        reason = parse_optional_int(node.attrs.get("reason"))
        code = parse_optional_int(node.attrs.get("code"))
        options.emit_incoming_failure(
            WaIncomingFailureEvent(
                raw_node=node,
                stanza_id=node.attrs.get("id"),
                chat_jid=node.attrs.get("from"),
                stanza_type=node.attrs.get("type"),
                offline="offline" in node.attrs,
                failure_reason=reason,
                failure_code=code,
                failure_message=node.attrs.get("message"),
                failure_url=node.attrs.get("url"),
            )
        )
        should_clear = reason is not None and reason in _LOGOUT_FAILURE_REASONS
        if should_clear or (
            reason is not None and reason in _DISCONNECT_FAILURE_REASONS
        ):
            assert reason is not None
            try:
                options.stop_comms()
                disconnect_reason = _FAILURE_REASON_TO_DISCONNECT.get(
                    reason, DISCONNECT_STREAM_ERROR_OTHER
                )
                await options.disconnect(disconnect_reason, should_clear, reason)
                if should_clear:
                    await options.clear_stored_credentials()
            except Exception as error:
                options.logger.warn(
                    "failed applying failure stanza action",
                    {
                        "reason": reason,
                        "clearStoredCredentials": should_clear,
                        "message": _error_message(error),
                    },
                )
        return True

    return handle


@dataclass(frozen=True, slots=True)
class IncomingNotificationHandlerOptions:
    """Options for :func:`create_incoming_notification_handler`."""

    logger: Logger
    send_node: SendNode
    emit_incoming_notification: Callable[[WaIncomingNotificationEvent], None]
    emit_mex_notification: Callable[[WaMexNotificationEvent], None]
    emit_unhandled_stanza: Callable[[WaIncomingUnhandledStanzaEvent], None]
    sync_app_state: Callable[[], Awaitable[None]] | None = None
    handle_media_retry_notification: Callable[[BinaryNode], None] | None = None


def create_incoming_notification_handler(
    options: IncomingNotificationHandlerOptions,
) -> Callable[[BinaryNode], Awaitable[bool]]:
    """Handle inbound notifications: debug-mirror, MEX/mediaretry routing, ack."""

    async def handle(node: BinaryNode) -> bool:
        notification_type = node.attrs.get("type") or ""
        classification = _classify_notification_type(notification_type)
        first_child_tag = (
            first_child.tag if (first_child := get_first_node_child(node)) else None
        )
        base = create_incoming_base_event(node)
        server_sync_collections = (
            get_node_children_non_empty_attr_values_by_tag(
                node, WA_NODE_TAGS["COLLECTION"], "name"
            )
            if notification_type == "server_sync"
            else []
        )
        details: dict[str, Any] | None = None
        if first_child_tag or server_sync_collections:
            details = {}
            if first_child_tag:
                details["firstChildTag"] = first_child_tag
            if server_sync_collections:
                details["collections"] = server_sync_collections
        options.emit_incoming_notification(
            WaIncomingNotificationEvent(
                raw_node=base.raw_node,
                stanza_id=base.stanza_id,
                chat_jid=base.chat_jid,
                stanza_type=base.stanza_type,
                offline=base.offline,
                notification_type=notification_type,
                classification=classification,
                details=details,
            )
        )
        if notification_type == "mex":
            parsed = parse_mex_notification(node)
            if parsed is not None:
                options.emit_mex_notification(_mex_event(base, parsed))
            else:
                options.emit_unhandled_stanza(
                    _unhandled(base, "notification.mex.parse_failed")
                )
        if notification_type == WA_NOTIFICATION_TYPES.get("MEDIA_RETRY"):
            if options.handle_media_retry_notification is not None:
                options.handle_media_retry_notification(node)
        if classification == "out_of_scope":
            options.emit_unhandled_stanza(
                _unhandled(base, f"notification.{notification_type}.out_of_scope")
            )
        elif classification == "unknown":
            options.emit_unhandled_stanza(
                _unhandled(
                    base, f"notification.{notification_type or 'unknown'}.not_supported"
                )
            )
        ack = build_inbound_ack(node)
        if ack is not None:
            await send_safe_ack(options.logger, options.send_node, ack)
        if notification_type == "server_sync" and server_sync_collections:
            collections_csv = ",".join(server_sync_collections)
            if options.sync_app_state is None:
                options.logger.warn(
                    "received server_sync notification without app-state sync runtime",
                    {"collections": collections_csv},
                )
                return True

            async def _sync() -> None:
                assert options.sync_app_state is not None
                try:
                    await options.sync_app_state()
                except Exception as error:
                    options.logger.warn(
                        "failed to sync app-state after server_sync notification",
                        {
                            "collections": collections_csv,
                            "message": _error_message(error),
                        },
                    )

            asyncio.ensure_future(_sync())
        return True

    return handle


def _unhandled(
    base: WaIncomingBaseEvent, reason: str
) -> WaIncomingUnhandledStanzaEvent:
    return WaIncomingUnhandledStanzaEvent(
        raw_node=base.raw_node,
        stanza_id=base.stanza_id,
        chat_jid=base.chat_jid,
        stanza_type=base.stanza_type,
        offline=base.offline,
        reason=reason,
    )


def _mex_event(
    base: WaIncomingBaseEvent, parsed: WaMexNotificationParsed
) -> WaMexNotificationEvent:
    return WaMexNotificationEvent(
        raw_node=base.raw_node,
        stanza_id=base.stanza_id,
        chat_jid=base.chat_jid,
        stanza_type=base.stanza_type,
        offline=base.offline,
        kind=parsed.kind,
        operation_name=parsed.operation_name,
        errors=list(parsed.errors),
        data=parsed.data,
        username=parsed.username,
        lid_jid=parsed.lid_jid,
        display_name=parsed.display_name,
        contact_hash=parsed.contact_hash,
        own_lid_jid=parsed.own_lid_jid,
        state=parsed.state,
        pin=parsed.pin,
        jid=parsed.jid,
        text=parsed.text,
        emoji=parsed.emoji,
        ephemeral_duration_sec=parsed.ephemeral_duration_sec,
        last_update_time=parsed.last_update_time,
        old_lid_jid=parsed.old_lid_jid,
        new_lid_jid=parsed.new_lid_jid,
        capping_status=parsed.capping_status,
        ote_status=parsed.ote_status,
        mv_status=parsed.mv_status,
        total_quota=parsed.total_quota,
        used_quota=parsed.used_quota,
        cycle_start_timestamp=parsed.cycle_start_timestamp,
        cycle_end_timestamp=parsed.cycle_end_timestamp,
        server_sent_timestamp=parsed.server_sent_timestamp,
    )


@dataclass(frozen=True, slots=True)
class IncomingRegistrationNotificationHandlerOptions:
    """Options for :func:`create_incoming_registration_notification_handler`."""

    logger: Logger
    send_node: SendNode
    emit_registration_code: Callable[[WaRegistrationCodeEvent], None]
    emit_account_takeover_notice: Callable[[WaAccountTakeoverNoticeEvent], None]


def create_incoming_registration_notification_handler(
    options: IncomingRegistrationNotificationHandlerOptions,
) -> Callable[[BinaryNode], Awaitable[bool]]:
    """Handle ``registration`` notifications: codes and takeover notices."""

    async def handle(node: BinaryNode) -> bool:
        if node.attrs.get("type") != WA_NOTIFICATION_TYPES.get("REGISTRATION"):
            return False
        parsed = parse_registration_notification(node)
        if parsed is None:
            return False
        base = create_incoming_base_event(node)
        if isinstance(parsed, ParsedRegistrationCode):
            options.emit_registration_code(
                WaRegistrationCodeEvent(
                    raw_node=base.raw_node,
                    stanza_id=base.stanza_id,
                    chat_jid=base.chat_jid,
                    stanza_type=base.stanza_type,
                    offline=base.offline,
                    code=parsed.code,
                    expiry_timestamp_ms=parsed.expiry_timestamp_ms,
                    from_device_id=parsed.from_device_id,
                )
            )
        elif isinstance(parsed, ParsedAccountTakeoverNotice):
            options.emit_account_takeover_notice(
                WaAccountTakeoverNoticeEvent(
                    raw_node=base.raw_node,
                    stanza_id=base.stanza_id,
                    chat_jid=base.chat_jid,
                    stanza_type=base.stanza_type,
                    offline=base.offline,
                    server_token=parsed.server_token,
                    attempt_timestamp_ms=parsed.attempt_timestamp_ms,
                    new_device_name=parsed.new_device_name,
                    new_device_platform=parsed.new_device_platform,
                    new_device_app_version=parsed.new_device_app_version,
                )
            )
        ack = build_inbound_ack(node)
        if ack is not None:
            await send_safe_ack(options.logger, options.send_node, ack)
        return True

    return handle


E = TypeVar("E")


class _ParsedNotifications(Protocol[E]):
    @property
    def events(self) -> list[E]: ...
    @property
    def unhandled(self) -> list[WaIncomingUnhandledStanzaEvent]: ...


def _create_typed_notification_handler(
    *,
    logger: Logger,
    send_node: SendNode,
    type: str,
    parse: Callable[[BinaryNode], _ParsedNotifications[E]],
    emit: Callable[[E], None],
    emit_unhandled_stanza: Callable[[WaIncomingUnhandledStanzaEvent], None],
) -> Callable[[BinaryNode], Awaitable[bool]]:
    async def handle(node: BinaryNode) -> bool:
        if node.attrs.get("type") != type:
            return False
        base = create_incoming_base_event(node)
        parsed = parse(node)
        for event in parsed.events:
            emit(event)
        for unhandled_event in parsed.unhandled:
            emit_unhandled_stanza(unhandled_event)
        if not parsed.events and not parsed.unhandled:
            emit_unhandled_stanza(_unhandled(base, f"notification.{type}.empty"))
        ack = build_inbound_ack(node)
        if ack is not None:
            await send_safe_ack(logger, send_node, ack)
        return True

    return handle


@dataclass(frozen=True, slots=True)
class IncomingBusinessNotificationHandlerOptions:
    """Options for :func:`create_incoming_business_notification_handler`."""

    logger: Logger
    send_node: SendNode
    emit_business_event: Callable[[WaBusinessEvent], None]
    emit_unhandled_stanza: Callable[[WaIncomingUnhandledStanzaEvent], None]


def create_incoming_business_notification_handler(
    options: IncomingBusinessNotificationHandlerOptions,
) -> Callable[[BinaryNode], Awaitable[bool]]:
    """Handle ``business`` notifications."""
    return _create_typed_notification_handler(
        logger=options.logger,
        send_node=options.send_node,
        type=WA_NOTIFICATION_TYPES["BUSINESS"],
        parse=parse_business_notification_events,
        emit=options.emit_business_event,
        emit_unhandled_stanza=options.emit_unhandled_stanza,
    )


@dataclass(frozen=True, slots=True)
class IncomingGroupNotificationHandlerOptions:
    """Options for :func:`create_incoming_group_notification_handler`."""

    logger: Logger
    send_node: SendNode
    emit_group_event: Callable[[WaGroupEvent], None]
    emit_unhandled_stanza: Callable[[WaIncomingUnhandledStanzaEvent], None]


def create_incoming_group_notification_handler(
    options: IncomingGroupNotificationHandlerOptions,
) -> Callable[[BinaryNode], Awaitable[bool]]:
    """Handle ``w:gp2`` group notifications."""
    return _create_typed_notification_handler(
        logger=options.logger,
        send_node=options.send_node,
        type=WA_NOTIFICATION_TYPES["GROUP"],
        parse=parse_group_notification_events,
        emit=options.emit_group_event,
        emit_unhandled_stanza=options.emit_unhandled_stanza,
    )


@dataclass(frozen=True, slots=True)
class IncomingPictureNotificationHandlerOptions:
    """Options for :func:`create_incoming_picture_notification_handler`."""

    logger: Logger
    send_node: SendNode
    emit_picture_event: Callable[[WaPictureEvent], None]
    emit_unhandled_stanza: Callable[[WaIncomingUnhandledStanzaEvent], None]


def create_incoming_picture_notification_handler(
    options: IncomingPictureNotificationHandlerOptions,
) -> Callable[[BinaryNode], Awaitable[bool]]:
    """Handle ``picture`` notifications."""
    return _create_typed_notification_handler(
        logger=options.logger,
        send_node=options.send_node,
        type=WA_NOTIFICATION_TYPES["PICTURE"],
        parse=parse_picture_notification_events,
        emit=options.emit_picture_event,
        emit_unhandled_stanza=options.emit_unhandled_stanza,
    )


@dataclass(frozen=True, slots=True)
class IncomingCallHandlerOptions:
    """Options for :func:`create_incoming_call_handler`."""

    logger: Logger
    send_node: SendNode
    emit_incoming_call: Callable[[WaIncomingCallEvent], None]
    get_current_credentials: Callable[[], WaAuthCredentials | None]


def create_incoming_call_handler(
    options: IncomingCallHandlerOptions,
) -> Callable[[BinaryNode], Awaitable[bool]]:
    """Handle inbound ``<call>`` stanzas: emit, then ack or receipt-respond."""

    async def handle(node: BinaryNode) -> bool:
        parsed = parse_call_node(node)
        base = create_incoming_base_event(node)
        options.emit_incoming_call(
            WaIncomingCallEvent(
                raw_node=base.raw_node,
                stanza_id=base.stanza_id,
                chat_jid=base.chat_jid,
                stanza_type=base.stanza_type,
                offline=base.offline,
                type=parsed.type,
                is_video=parsed.is_video,
                payload_tag=parsed.payload_tag,
                call_id=parsed.call_id,
                call_creator_jid=parsed.call_creator_jid,
                sender_lid_jid=parsed.sender_lid_jid,
                caller_pn_jid=parsed.caller_pn_jid,
                group_jid=parsed.group_jid,
                caller_username=parsed.caller_username,
                caller_country_code=parsed.caller_country_code,
                caller_push_name=parsed.caller_push_name,
                peer_platform=parsed.peer_platform,
                peer_app_version=parsed.peer_app_version,
                timestamp_seconds=parsed.timestamp_seconds,
                end_timestamp_seconds=parsed.end_timestamp_seconds,
                silence_reason=parsed.silence_reason,
                group_info=parsed.group_info,
            )
        )
        peer_jid = node.attrs.get("from")
        stanza_id = node.attrs.get("id")
        if not peer_jid or not stanza_id:
            options.logger.warn(
                "incoming call missing required attrs for ack",
                {
                    "hasFrom": peer_jid is not None,
                    "hasId": stanza_id is not None,
                    "payloadTag": parsed.payload_tag,
                },
            )
            return True
        payload_tag = parsed.payload_tag
        is_receipt_type = (
            parsed.type != "unknown" and parsed.type in CALL_RECEIPT_PAYLOAD_TAGS
        )
        if (
            is_receipt_type
            and payload_tag
            and parsed.call_id
            and parsed.call_creator_jid
        ):
            credentials = options.get_current_credentials()
            from_jid: str | None = None
            try:
                me_lid = credentials.me_lid if credentials is not None else None
                me_jid = credentials.me_jid if credentials is not None else None
                if _is_lid_jid(peer_jid):
                    from_jid = _normalize_device_jid(me_lid) if me_lid else None
                else:
                    from_jid = _to_user_jid(me_jid) if me_jid else None
            except Exception as error:
                options.logger.warn(
                    "failed to derive call receipt from jid",
                    {
                        "peerJid": peer_jid,
                        "meLid": credentials.me_lid
                        if credentials is not None
                        else None,
                        "meJid": credentials.me_jid
                        if credentials is not None
                        else None,
                        "message": _error_message(error),
                    },
                )
                from_jid = None
            receipt_attrs: dict[str, str] = {"id": stanza_id, "to": peer_jid}
            if from_jid:
                receipt_attrs["from"] = from_jid
            response = _build_custom_receipt(
                receipt_attrs,
                content=[
                    BinaryNode(
                        tag=payload_tag,
                        attrs={
                            "call-id": parsed.call_id,
                            "call-creator": parsed.call_creator_jid,
                        },
                    )
                ],
            )
        else:
            response = _build_custom_ack(
                ack_class=_ACK_CLASS_CALL,
                to=peer_jid,
                stanza_id=stanza_id,
                type=payload_tag,
            )
        await send_safe_ack(options.logger, options.send_node, response)
        return True

    return handle
