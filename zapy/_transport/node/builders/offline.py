"""Offline-resume node builders (mirrors ``builders/offline.ts``)."""

from __future__ import annotations

from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._transport.types import BinaryNode


def build_offline_batch_node(count: int) -> BinaryNode:
    """Build the ``<ib><offline_batch count=.../>`` resume window request."""
    return BinaryNode(
        tag=WA_NODE_TAGS["INFO_BULLETIN"],
        attrs={},
        content=[
            BinaryNode(tag="offline_batch", attrs={"count": str(count)}),
        ],
    )


__all__ = ["build_offline_batch_node"]
