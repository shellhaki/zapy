"""Registration notification parser (``src/client/events/registration.ts``)."""

from __future__ import annotations

from dataclasses import dataclass

from zapy._transport.node.helpers import get_first_node_child
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int

# Mirrors ``WA_REGISTRATION_NOTIFICATION_TAGS`` in ``src/protocol/notification.ts``.
_WA_OLD_REGISTRATION = "wa_old_registration"
_DEVICE_LOGOUT = "device_logout"


@dataclass(frozen=True, slots=True)
class ParsedRegistrationCode:
    """A ``wa_old_registration`` code the user must confirm on the primary device."""

    kind: str
    code: str
    expiry_timestamp_ms: int
    from_device_id: str


@dataclass(frozen=True, slots=True)
class ParsedAccountTakeoverNotice:
    """A ``device_logout`` notice: another device is trying to take over the account."""

    kind: str
    server_token: str
    attempt_timestamp_ms: int
    new_device_name: str | None = None
    new_device_platform: str | None = None
    new_device_app_version: str | None = None


def parse_registration_notification(
    node: BinaryNode,
) -> ParsedRegistrationCode | ParsedAccountTakeoverNotice | None:
    """Parse a ``registration`` notification into its code or takeover variant."""
    first_child = get_first_node_child(node)
    if first_child is None:
        return None
    if first_child.tag == _WA_OLD_REGISTRATION:
        code = first_child.attrs.get("code")
        expiry_seconds = parse_optional_int(first_child.attrs.get("expiry_t"))
        from_device_id = first_child.attrs.get("device_id")
        if not code or expiry_seconds is None or not from_device_id:
            return None
        return ParsedRegistrationCode(
            kind="registration_code",
            code=code,
            expiry_timestamp_ms=expiry_seconds * 1000,
            from_device_id=from_device_id,
        )
    if first_child.tag == _DEVICE_LOGOUT:
        server_token = first_child.attrs.get("id")
        t_seconds = parse_optional_int(first_child.attrs.get("t"))
        if not server_token or t_seconds is None:
            return None
        return ParsedAccountTakeoverNotice(
            kind="account_takeover_notice",
            server_token=server_token,
            attempt_timestamp_ms=t_seconds * 1000,
            new_device_name=first_child.attrs.get("device"),
            new_device_platform=first_child.attrs.get("new_device_platform"),
            new_device_app_version=first_child.attrs.get("new_device_app_version"),
        )
    return None
