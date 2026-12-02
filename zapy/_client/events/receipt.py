"""Receipt helpers (``src/client/events/receipt.ts``)."""

from __future__ import annotations

from dataclasses import dataclass, field

from zapy._protocol import defaults as _defaults
from zapy._transport.node.helpers import (
    find_node_child,
    get_node_children_non_empty_attr_values_by_tag,
    has_node_child,
)
from zapy._transport.types import BinaryNode

# Mirrors ``WA_MESSAGE_TYPES.RECEIPT_TYPE_VIEW`` in ``src/protocol/message.ts``.
_RECEIPT_TYPE_VIEW = "view"


def _server_of(jid: str) -> str:
    return jid.rsplit("@", 1)[-1] if "@" in jid else ""


def _is_group_or_broadcast_jid(jid: str) -> bool:
    server = _server_of(jid)
    return server in (_defaults.GROUP_SERVER, _defaults.BROADCAST_SERVER)


@dataclass(frozen=True, slots=True)
class ReceiptTarget:
    """One message id a ``<receipt>`` may acknowledge."""

    chat_jid: str
    id: str
    sender_jid: str | None = None
    is_group_chat: bool | None = None
    is_broadcast_chat: bool | None = None


@dataclass(frozen=True, slots=True)
class AggregatedReceiptGroup:
    """Batch of ids for one chat (and one sender, for group/broadcast chats)."""

    jid: str
    ids: list[str] = field(default_factory=list)
    participant: str | None = None


def _needs_participant(target: ReceiptTarget) -> bool:
    if target.is_group_chat is not None or target.is_broadcast_chat is not None:
        return target.is_group_chat is True or target.is_broadcast_chat is True
    return _is_group_or_broadcast_jid(target.chat_jid)


def aggregate_receipt_targets(
    targets: list[ReceiptTarget],
) -> list[AggregatedReceiptGroup]:
    """Group receipt targets by chat (and sender for group/broadcast chats)."""
    groups: dict[str, AggregatedReceiptGroup] = {}
    order: list[str] = []
    for target in targets:
        participant: str | None = None
        if (
            _needs_participant(target)
            and target.sender_jid is not None
            and target.sender_jid != target.chat_jid
        ):
            participant = target.sender_jid
        key = f"{target.chat_jid}|{participant or ''}"
        group = groups.get(key)
        if group is None:
            group = AggregatedReceiptGroup(jid=target.chat_jid, participant=participant)
            groups[key] = group
            order.append(key)
        group.ids.append(target.id)
    return [groups[key] for key in order]


def extract_receipt_ids(node: BinaryNode) -> list[str]:
    """Resolve every message id a ``<receipt>`` acknowledges.

    Mirrors WhatsApp Web's ``externalIds``: a batch receipt carries the extra
    ids in a ``<list><item id=.../>`` block while the top-level ``id`` is one
    of them.

    - ``<list><item>`` ids come first. For ``type="view"`` receipts the item
      key is ``server_id`` (not ``id``), and the top-level id is NOT appended.
    - Otherwise the top-level ``id`` is appended last.
    - Aggregated receipts (carrying a ``<participants>`` child) are out of
      scope: their ids live in ``<user>`` children, so this falls back to the
      single top-level id for them.

    No dedup: matches wa-web, which pushes the top id without checking the list.
    """
    top_id = node.attrs.get("id")
    if has_node_child(node, "participants"):
        return [top_id] if top_id else []

    is_view = node.attrs.get("type") == _RECEIPT_TYPE_VIEW
    list_node = find_node_child(node, "list")
    ids = (
        get_node_children_non_empty_attr_values_by_tag(
            list_node, "item", "server_id" if is_view else "id"
        )
        if list_node is not None
        else []
    )
    if not is_view and top_id:
        ids.append(top_id)
    return ids
