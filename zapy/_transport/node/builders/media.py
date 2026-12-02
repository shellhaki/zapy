"""Media-conn node builders (mirrors ``builders/media.ts``)."""

from __future__ import annotations

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode


def build_media_conn_iq() -> BinaryNode:
    """Build the ``<iq type=set xmlns=w:m><media_conn/>`` stanza."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["MEDIA"],
        [BinaryNode(tag=WA_NODE_TAGS["MEDIA_CONN"], attrs={})],
    )


__all__ = ["build_media_conn_iq"]
