"""Chatstate (typing indicator) parser (``src/client/events/chatstate.ts``)."""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._transport.node.helpers import get_first_node_child
from zapy._transport.types import BinaryNode

# Mirrors ``WA_CHATSTATE_MEDIA`` in ``src/protocol/presence.ts``.
_CHATSTATE_MEDIA_AUDIO = "audio"


@dataclass(frozen=True, slots=True)
class ParsedChatstate:
    """A ``<chatstate>`` stanza: state plus optional media and participant."""

    state: str
    media: str | None = None
    participant_jid: str | None = None


def parse_chatstate_node(node: BinaryNode) -> ParsedChatstate | None:
    """Parse a ``<chatstate>`` stanza; ``None`` for other children."""
    child = get_first_node_child(node)
    if child is None:
        return None
    if child.tag != WA_NODE_TAGS["COMPOSING"] and child.tag != WA_NODE_TAGS["PAUSED"]:
        return None
    media: str | None = None
    if (
        child.tag == WA_NODE_TAGS["COMPOSING"]
        and child.attrs.get("media") == _CHATSTATE_MEDIA_AUDIO
    ):
        media = _CHATSTATE_MEDIA_AUDIO
    return ParsedChatstate(
        state=child.tag,
        media=media,
        participant_jid=node.attrs.get("participant"),
    )
