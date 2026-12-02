"""AB-props IQ-result parser (``src/client/events/abprops.ts``)."""

from __future__ import annotations

from dataclasses import dataclass, field

from zapy._transport.node.helpers import find_node_child, get_node_children
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int


@dataclass(frozen=True, slots=True)
class AbPropResponseEntry:
    """One ``<prop>`` entry of an abprops sync result."""

    config_code: int
    config_value: str | None


@dataclass(frozen=True, slots=True)
class AbPropSyncResult:
    """Parsed ``<props>`` payload of an abprops IQ result."""

    ab_key: str | None = None
    hash: str | None = None
    refresh: int | None = None
    refresh_id: int | None = None
    is_delta_update: bool = False
    props: list[AbPropResponseEntry] = field(default_factory=list)


def parse_ab_props_iq_result(node: BinaryNode) -> AbPropSyncResult:
    """Parse the ``<props>`` payload of an abprops IQ result."""
    props_node = find_node_child(node, "props")
    if props_node is None:
        return AbPropSyncResult()
    props: list[AbPropResponseEntry] = []
    for child in get_node_children(props_node):
        if child.tag != "prop":
            continue
        config_code = parse_optional_int(child.attrs.get("config_code"))
        if config_code is None:
            continue
        props.append(
            AbPropResponseEntry(
                config_code=config_code,
                config_value=child.attrs.get("config_value"),
            )
        )
    attrs = props_node.attrs
    return AbPropSyncResult(
        ab_key=attrs.get("ab_key"),
        hash=attrs.get("hash"),
        refresh=parse_optional_int(attrs.get("refresh")),
        refresh_id=parse_optional_int(attrs.get("refresh_id")),
        is_delta_update=attrs.get("delta_update") == "true",
        props=props,
    )
