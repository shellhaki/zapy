"""Username notification helpers (``src/client/events/username.ts``)."""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._transport.node.helpers import find_node_child
from zapy._transport.types import BinaryNode


def normalize_username(username: str) -> str:
    """Strip the display-only ``@`` prefix (mirrors ``src/protocol/username.ts``).

    WhatsApp Web tolerates and drops a leading ``@``, so stanza and user
    input go through here first.
    """
    return username[1:] if username.startswith("@") else username


@dataclass(frozen=True, slots=True)
class WaOwnUsernameNotificationEvent:
    """Own-username change carried by an ``account_sync`` notification."""

    raw_node: BinaryNode
    stanza_id: str | None
    chat_jid: str | None
    stanza_type: str | None
    offline: bool
    kind: str
    username: str | None


def parse_own_username_notification(
    node: BinaryNode,
) -> WaOwnUsernameNotificationEvent | None:
    """Read the ``<username>`` child of an ``account_sync`` notification.

    Returns ``None`` when there is none. Shapes are tried in WhatsApp Web's
    order, so ``action="modify"`` wins over a handle when a stanza carries
    both.
    """
    username_node = find_node_child(node, WA_NODE_TAGS["USERNAME"])
    if username_node is None:
        return None
    offline = "offline" in node.attrs
    if username_node.attrs.get("action") == "modify":
        return WaOwnUsernameNotificationEvent(
            raw_node=node,
            stanza_id=node.attrs.get("id"),
            chat_jid=node.attrs.get("from"),
            stanza_type=node.attrs.get("type"),
            offline=offline,
            kind="modify",
            username=None,
        )
    raw_username = username_node.attrs.get("username")
    if raw_username is not None:
        return WaOwnUsernameNotificationEvent(
            raw_node=node,
            stanza_id=node.attrs.get("id"),
            chat_jid=node.attrs.get("from"),
            stanza_type=node.attrs.get("type"),
            offline=offline,
            kind="set",
            username=normalize_username(raw_username),
        )
    return WaOwnUsernameNotificationEvent(
        raw_node=node,
        stanza_id=node.attrs.get("id"),
        chat_jid=node.attrs.get("from"),
        stanza_type=node.attrs.get("type"),
        offline=offline,
        kind="delete",
        username=None,
    )
