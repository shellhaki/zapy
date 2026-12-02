"""MEX (GraphQL) notification parser (``src/client/events/mex-notification.ts``)."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from typing import Any, Callable

from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._transport.node.helpers import find_node_child
from zapy._transport.types import BinaryNode


def _try_as_record(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return value
    return None


def _try_as_string(value: Any) -> str | None:
    if isinstance(value, str) and len(value) > 0:
        return value
    return None


def _try_as_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        normalized = value.strip()
        if not normalized:
            return None
        try:
            parsed = float(normalized)
        except ValueError:
            return None
        return parsed if math.isfinite(parsed) else None
    return None


@dataclass(frozen=True, slots=True)
class WaMexNotificationGraphQlError:
    """One entry of the ``errors`` array of a MEX notification."""

    message: str | None = None
    path: list[str] | None = None
    extensions: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class WaMexNotificationParsed:
    """A MEX notification with its ``update`` payload normalized by operation name."""

    kind: str
    operation_name: str
    errors: list[WaMexNotificationGraphQlError] = field(default_factory=list)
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


def _normalize_username_set(data: Any) -> dict[str, Any] | None:
    outer = _try_as_record(data)
    payload = (
        _try_as_record(outer.get("xwa2_notify_username_on_change")) if outer else None
    )
    if payload is None:
        return None
    username = _try_as_string(payload.get("username"))
    lid_jid = _try_as_string(payload.get("lid"))
    if not username or not lid_jid:
        return None
    return {
        "kind": "username_set",
        "operation_name": "UsernameSetNotification",
        "username": username,
        "lid_jid": lid_jid,
    }


def _normalize_username_delete(data: Any) -> dict[str, Any] | None:
    outer = _try_as_record(data)
    payload = (
        _try_as_record(outer.get("xwa2_notify_username_delete")) if outer else None
    )
    if payload is None:
        return None
    lid_jid = _try_as_string(payload.get("lid"))
    if not lid_jid:
        return None
    return {
        "kind": "username_delete",
        "operation_name": "UsernameDeleteNotification",
        "lid_jid": lid_jid,
        "display_name": _try_as_string(payload.get("display_name")),
    }


def _normalize_username_update_hint(data: Any) -> dict[str, Any] | None:
    outer = _try_as_record(data)
    payload = (
        _try_as_record(outer.get("xwa2_notify_username_on_update_side_sub"))
        if outer
        else None
    )
    if payload is None:
        return None
    contact_hash = _try_as_string(payload.get("hash"))
    if not contact_hash:
        return None
    return {
        "kind": "username_update_hint",
        "operation_name": "UsernameUpdateNotification",
        "contact_hash": contact_hash,
    }


def _normalize_own_username_sync(data: Any) -> dict[str, Any] | None:
    outer = _try_as_record(data)
    payload = _try_as_record(outer.get("xwa2_notify_wa_user")) if outer else None
    if payload is None:
        return None
    own_lid_jid = _try_as_string(payload.get("lid_jid"))
    if not own_lid_jid:
        return None
    info = _try_as_record(payload.get("username_info"))
    return {
        "kind": "own_username_sync",
        "operation_name": "AccountSyncUsernameNotification",
        "own_lid_jid": own_lid_jid,
        "username": _try_as_string(info.get("username")) if info else None,
        "state": _try_as_string(info.get("state")) if info else None,
        "pin": _try_as_string(info.get("pin")) if info else None,
    }


def _normalize_text_status_update(data: Any) -> dict[str, Any] | None:
    outer = _try_as_record(data)
    payload = (
        _try_as_record(outer.get("xwa2_notify_text_status_on_update"))
        if outer
        else None
    )
    if payload is None:
        return None
    jid = _try_as_string(payload.get("jid"))
    if not jid:
        return None
    emoji_node = _try_as_record(payload.get("emoji"))
    return {
        "kind": "text_status_update",
        "operation_name": "TextStatusUpdateNotification",
        "jid": jid,
        "text": _try_as_string(payload.get("text")),
        "emoji": _try_as_string(emoji_node.get("content")) if emoji_node else None,
        "ephemeral_duration_sec": _try_as_number(payload.get("ephemeral_duration_sec")),
        "last_update_time": _try_as_number(payload.get("last_update_time")),
    }


def _normalize_text_status_update_hint(data: Any) -> dict[str, Any] | None:
    outer = _try_as_record(data)
    payload = (
        _try_as_record(outer.get("xwa2_notify_text_status_on_update_side_sub"))
        if outer
        else None
    )
    if payload is None:
        return None
    contact_hash = _try_as_string(payload.get("hash"))
    if not contact_hash:
        return None
    return {
        "kind": "text_status_update_hint",
        "operation_name": "TextStatusUpdateNotificationSideSub",
        "contact_hash": contact_hash,
    }


def _normalize_lid_change(data: Any) -> dict[str, Any] | None:
    outer = _try_as_record(data)
    payload = _try_as_record(outer.get("xwa2_notify_lid_change")) if outer else None
    if payload is None:
        return None
    old_lid_jid = _try_as_string(payload.get("old"))
    new_lid_jid = _try_as_string(payload.get("new"))
    if not old_lid_jid or not new_lid_jid:
        return None
    return {
        "kind": "lid_change",
        "operation_name": "LidChangeNotification",
        "old_lid_jid": old_lid_jid,
        "new_lid_jid": new_lid_jid,
    }


def _normalize_message_capping(data: Any) -> dict[str, Any] | None:
    outer = _try_as_record(data)
    payload = (
        _try_as_record(outer.get("xwa2_notify_new_chat_messages_capping_info_update"))
        if outer
        else None
    )
    if payload is None:
        return None
    capping_status = _try_as_string(payload.get("capping_status"))
    if not capping_status:
        return None
    return {
        "kind": "message_capping",
        "operation_name": "MessageCappingInfoNotification",
        "capping_status": capping_status,
        "ote_status": _try_as_string(payload.get("ote_status")),
        "mv_status": _try_as_string(payload.get("mv_status")),
        "total_quota": _try_as_number(payload.get("total_quota")),
        "used_quota": _try_as_number(payload.get("used_quota")),
        "cycle_start_timestamp": _try_as_number(payload.get("cycle_start_timestamp")),
        "cycle_end_timestamp": _try_as_number(payload.get("cycle_end_timestamp")),
        "server_sent_timestamp": _try_as_number(payload.get("server_sent_timestamp")),
    }


_OP_NORMALIZERS: dict[str, Callable[[Any], dict[str, Any] | None]] = {
    "UsernameSetNotification": _normalize_username_set,
    "UsernameDeleteNotification": _normalize_username_delete,
    "UsernameUpdateNotification": _normalize_username_update_hint,
    "AccountSyncUsernameNotification": _normalize_own_username_sync,
    "TextStatusUpdateNotification": _normalize_text_status_update,
    "TextStatusUpdateNotificationSideSub": _normalize_text_status_update_hint,
    "LidChangeNotification": _normalize_lid_change,
    "MessageCappingInfoNotification": _normalize_message_capping,
}


def _coerce_graphql_errors(raw: Any) -> list[WaMexNotificationGraphQlError]:
    if not isinstance(raw, list):
        return []
    errors: list[WaMexNotificationGraphQlError] = []
    for item in raw:
        record = _try_as_record(item)
        if record is None:
            continue
        message = record.get("message")
        path = record.get("path")
        extensions = _try_as_record(record.get("extensions"))
        errors.append(
            WaMexNotificationGraphQlError(
                message=message if isinstance(message, str) else None,
                path=[str(p) for p in path] if isinstance(path, list) else None,
                extensions=dict(extensions) if extensions is not None else None,
            )
        )
    return errors


def parse_mex_notification(node: BinaryNode) -> WaMexNotificationParsed | None:
    """Parse a ``type="mex"`` notification's ``<update>`` GraphQL payload."""
    if node.tag != WA_NODE_TAGS["NOTIFICATION"] or node.attrs.get("type") != "mex":
        return None
    update_node = find_node_child(node, "update")
    if update_node is None:
        return None
    operation_name = update_node.attrs.get("op_name")
    if not operation_name:
        return None
    content = update_node.content
    if isinstance(content, (bytes, bytearray)):
        try:
            payload_text = bytes(content).decode("utf-8")
        except UnicodeDecodeError:
            return None
    elif isinstance(content, str):
        payload_text = content
    else:
        return None
    try:
        parsed_raw: Any = json.loads(payload_text)
    except json.JSONDecodeError:
        return None
    parsed = _try_as_record(parsed_raw)
    if parsed is None:
        return None
    errors = _coerce_graphql_errors(parsed.get("errors"))
    data = parsed.get("data")
    normalizer = _OP_NORMALIZERS.get(operation_name)
    if normalizer is not None:
        normalized = normalizer(data)
        if normalized is not None:
            fields: dict[str, Any] = dict(normalized)
            fields["errors"] = errors
            return WaMexNotificationParsed(**fields)
    return WaMexNotificationParsed(
        kind="unknown", operation_name=operation_name, data=data, errors=errors
    )
