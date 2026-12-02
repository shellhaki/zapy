"""Bot node builders (mirrors ``src/transport/node/builders/bot.ts``)."""

from __future__ import annotations

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode

# Verbatim ``src/transport/node/builders/bot.ts``.
BOT_LIST_VERSION: str = "2"


def build_bot_list_iq(version: str = BOT_LIST_VERSION) -> BinaryNode:
    """Build the ``<iq type=get xmlns=bot><bot v=2/>`` list query."""
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["BOT"],
        [BinaryNode(tag=WA_NODE_TAGS["BOT"], attrs={"v": version})],
    )


def build_get_bot_profile_usync_query_node() -> BinaryNode:
    """Build the ``<bot><profile v=1/>`` usync protocol node."""
    return BinaryNode(
        tag=WA_NODE_TAGS["BOT"],
        attrs={},
        content=[BinaryNode(tag="profile", attrs={"v": "1"})],
    )


def build_bot_profile_usync_user_node_content(
    persona_id: str | None = None,
) -> list[BinaryNode]:
    """Build the per-user ``<bot><profile [persona_id]/>`` usync content."""
    return [
        BinaryNode(
            tag=WA_NODE_TAGS["BOT"],
            attrs={},
            content=[
                BinaryNode(
                    tag="profile",
                    attrs={"persona_id": persona_id} if persona_id else {},
                )
            ],
        )
    ]


__all__ = [
    "BOT_LIST_VERSION",
    "build_bot_list_iq",
    "build_bot_profile_usync_user_node_content",
    "build_get_bot_profile_usync_query_node",
]
