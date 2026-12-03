"""Passive-mode stanza builder (full implementation of ``builders/passive.ts``)."""

from __future__ import annotations

from typing import Literal

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_XMLNS
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode

WaPassiveMode = Literal["active", "passive"]


def build_passive_mode_iq_node(mode: WaPassiveMode) -> BinaryNode:
    """Build the ``<iq type=set xmlns=passive>`` mode-switch stanza."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["PASSIVE"],
        [BinaryNode(tag=mode, attrs={})],
    )


__all__ = [
    "WaPassiveMode",
    "build_passive_mode_iq_node",
]
