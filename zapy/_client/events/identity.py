"""Identity-change notification parser (``src/client/events/identity.ts``)."""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._transport.node.helpers import get_first_node_child
from zapy._transport.types import BinaryNode


@dataclass(frozen=True, slots=True)
class IdentityChangeNotification:
    """A device-identity change announced for a contact."""

    from_jid: str
    stanza_id: str
    display_name: str | None = None
    lid: str | None = None
    offline: str | None = None


def parse_identity_change_notification(
    node: BinaryNode,
) -> IdentityChangeNotification | None:
    """Parse an identity-change notification; ``None`` without ``<identity>``."""
    child = get_first_node_child(node)
    if child is None or child.tag != WA_NODE_TAGS["IDENTITY"]:
        return None
    from_jid = node.attrs.get("from")
    stanza_id = node.attrs.get("id")
    if not from_jid or not stanza_id:
        return None
    return IdentityChangeNotification(
        from_jid=from_jid,
        stanza_id=stanza_id,
        display_name=node.attrs.get("display_name"),
        lid=node.attrs.get("lid"),
        offline=node.attrs.get("offline"),
    )
