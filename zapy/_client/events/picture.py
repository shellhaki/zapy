"""Picture-change notification parser (``src/client/events/picture.ts``)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from zapy._transport.node.helpers import find_node_child
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int

if TYPE_CHECKING:
    from zapy._client.events.incoming import WaIncomingUnhandledStanzaEvent

PICTURE_ACTION_TAGS = ("set", "delete", "request", "set_avatar")


@dataclass(frozen=True, slots=True)
class WaPictureEvent:
    """A ``picture`` notification: who changed whose picture, and the new picture id."""

    raw_node: BinaryNode
    stanza_id: str | None
    chat_jid: str | None
    stanza_type: str | None
    offline: bool
    action: str
    target_jid: str | None = None
    author_jid: str | None = None
    timestamp_seconds: int | None = None
    picture_id: int | None = None
    contact_hash: str | None = None


@dataclass(frozen=True, slots=True)
class WaParsePictureNotificationResult:
    """Outcome of ``parse_picture_notification_events``."""

    events: list[WaPictureEvent]
    unhandled: list[WaIncomingUnhandledStanzaEvent]


def parse_picture_notification_events(
    node: BinaryNode,
) -> WaParsePictureNotificationResult:
    """Parse a ``picture`` notification into at most one typed event."""
    for action in PICTURE_ACTION_TAGS:
        action_node = find_node_child(node, action)
        if action_node is None:
            continue
        event = WaPictureEvent(
            raw_node=node,
            stanza_id=node.attrs.get("id"),
            chat_jid=node.attrs.get("from"),
            stanza_type=node.attrs.get("type"),
            offline="offline" in node.attrs,
            action=action,
            target_jid=action_node.attrs.get("jid"),
            author_jid=action_node.attrs.get("author"),
            timestamp_seconds=parse_optional_int(node.attrs.get("t")),
            picture_id=parse_optional_int(action_node.attrs.get("id"))
            if action == "set"
            else None,
            contact_hash=action_node.attrs.get("hash"),
        )
        return WaParsePictureNotificationResult(events=[event], unhandled=[])
    return WaParsePictureNotificationResult(events=[], unhandled=[])
