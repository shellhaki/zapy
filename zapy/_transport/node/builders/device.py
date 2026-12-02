"""Companion-device node builders (mirrors ``builders/device.ts``).

Covers the web-side ``remove-companion-device`` IQ. The primary-side
pair-device handshake lives in ``mobile.py``.
"""

from __future__ import annotations

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_XMLNS
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode


def build_remove_companion_device_iq(device_jid: str, reason: str) -> BinaryNode:
    """Build the ``remove-companion-device`` IQ unlinking one companion."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["MD"],
        [
            BinaryNode(
                tag="remove-companion-device",
                attrs={"jid": device_jid, "reason": reason},
            )
        ],
    )


__all__ = ["build_remove_companion_device_iq"]
