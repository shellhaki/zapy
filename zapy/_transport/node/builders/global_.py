"""Ack/iq builders needed by auth (subset of ``builders/global.ts``).

Only ``build_ack_node`` (notification branch), ``build_iq_result_node`` and
``build_iq_error_node`` live here for now; the rest of ``global.ts`` lands
with its consumer layers.
"""

from __future__ import annotations

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS
from zapy._transport.types import BinaryNode

# Tag verified against protocol/message.ts (WA_MESSAGE_TAGS.ACK = "ack");
# the full message table lands with the message layer.
_ACK_TAG = "ack"


def build_ack_node(
    *,
    kind: str,
    node: BinaryNode,
    type_override: str | None = None,
    include_type: bool = True,
    include_participant: bool = False,
    content: bytes | str | list[BinaryNode] | None = None,
) -> BinaryNode:
    """Notification ack: ``<ack to class=notification [type] [id] [participant]/>``."""
    if kind != "notification":
        raise NotImplementedError(
            "only notification acks are ported so far (see PORTING_STATUS.md)"
        )
    attrs: dict[str, str] = {
        "to": node.attrs.get("from", _defaults.HOST_DOMAIN),
        "class": WA_NODE_TAGS["NOTIFICATION"],
    }
    if include_type:
        attrs["type"] = (
            type_override or node.attrs.get("type") or WA_NODE_TAGS["NOTIFICATION"]
        )
    if node.attrs.get("id"):
        attrs["id"] = node.attrs["id"]
    if include_participant and node.attrs.get("participant"):
        attrs["participant"] = node.attrs["participant"]
    return BinaryNode(tag=_ACK_TAG, attrs=attrs, content=content)


def build_iq_result_node(iq_node: BinaryNode) -> BinaryNode:
    """``<iq type=result/>`` echoing the request id."""
    attrs: dict[str, str] = {
        "to": iq_node.attrs.get("from", _defaults.HOST_DOMAIN),
        "type": WA_IQ_TYPES["RESULT"],
    }
    if iq_node.attrs.get("id"):
        attrs["id"] = iq_node.attrs["id"]
    return BinaryNode(tag=WA_NODE_TAGS["IQ"], attrs=attrs)


def build_iq_error_node(iq_node: BinaryNode, *, code: int, text: str) -> BinaryNode:
    """``<iq type=error><error code text/></iq>`` echoing the request id."""
    attrs: dict[str, str] = {
        "to": iq_node.attrs.get("from", _defaults.HOST_DOMAIN),
        "type": WA_IQ_TYPES["ERROR"],
    }
    if iq_node.attrs.get("id"):
        attrs["id"] = iq_node.attrs["id"]
    return BinaryNode(
        tag=WA_NODE_TAGS["IQ"],
        attrs=attrs,
        content=[
            BinaryNode(
                tag=WA_NODE_TAGS["ERROR"],
                attrs={"code": str(code), "text": text},
            )
        ],
    )
