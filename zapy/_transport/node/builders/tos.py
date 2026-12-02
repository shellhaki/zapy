"""Terms-of-service node builders (mirrors ``builders/tos.ts``)."""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_XMLNS
from zapy._transport.node.helpers import find_node_child, get_node_children
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int


def _notice_nodes(notice_ids: list[str]) -> list[BinaryNode]:
    return [
        BinaryNode(tag="notice", attrs={"id": notice_id}) for notice_id in notice_ids
    ]


def build_tos_query_iq(notice_ids: list[str]) -> BinaryNode:
    """Build the ``<iq type=get xmlns=tos>`` notice-state query."""
    if len(notice_ids) == 0:
        raise ValueError("tos query requires at least one notice id")
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["TOS"],
        [BinaryNode(tag="request", attrs={}, content=_notice_nodes(notice_ids))],
    )


def build_tos_update_iq(notice_ids: list[str]) -> BinaryNode:
    """Build the ``<iq type=set xmlns=tos>`` notice-accept update."""
    if len(notice_ids) == 0:
        raise ValueError("tos update requires at least one notice id")
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["TOS"],
        [
            BinaryNode(
                tag="request",
                attrs={"type": "session_update"},
                content=_notice_nodes(notice_ids),
            )
        ],
    )


@dataclass(frozen=True, slots=True)
class WaTosNoticeState:
    """One notice plus whether the account accepted it."""

    id: str = ""
    accepted: bool = False


@dataclass(frozen=True, slots=True)
class WaTosQueryResult:
    """Parsed ``<tos>`` query response: refresh hint plus notice states."""

    refresh_seconds: int = 0
    notices: tuple[WaTosNoticeState, ...] = ()


def parse_tos_query_response(node: BinaryNode) -> WaTosQueryResult:
    """Parse the ``<tos refresh><notice id state/>*`` query response."""
    tos_node = find_node_child(node, "tos")
    if tos_node is None:
        raise ValueError("tos response missing <tos> node")
    refresh_seconds = parse_optional_int(tos_node.attrs.get("refresh")) or 0
    notices: list[WaTosNoticeState] = []
    for child in get_node_children(tos_node):
        if child.tag != "notice":
            continue
        notice_id = child.attrs.get("id")
        if not notice_id:
            continue
        notices.append(
            WaTosNoticeState(id=notice_id, accepted=child.attrs.get("state") != "false")
        )
    return WaTosQueryResult(refresh_seconds=refresh_seconds, notices=tuple(notices))


__all__ = [
    "WaTosNoticeState",
    "WaTosQueryResult",
    "build_tos_query_iq",
    "build_tos_update_iq",
    "parse_tos_query_response",
]
