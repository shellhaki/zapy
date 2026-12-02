"""AB-props node builders (mirrors ``src/transport/node/builders/abprops.ts``)."""

from __future__ import annotations

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_XMLNS
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode

# Verbatim ``src/protocol/abprops.ts``.
WA_ABPROPS_PROTOCOL_VERSION: str = "1"


def build_get_ab_props_iq(
    *,
    hash: str | None = None,
    refresh_id: int | None = None,
) -> BinaryNode:
    """Build the ``<iq type=get xmlns=abt><props .../>`` sync request."""
    props_attrs: dict[str, str] = {"protocol": WA_ABPROPS_PROTOCOL_VERSION}
    if hash:
        props_attrs["hash"] = hash
    if refresh_id is not None:
        props_attrs["refresh_id"] = str(refresh_id)
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["ABPROPS"],
        [BinaryNode(tag="props", attrs=props_attrs)],
    )


__all__ = ["WA_ABPROPS_PROTOCOL_VERSION", "build_get_ab_props_iq"]
