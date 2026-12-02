"""Offline preview-manifest parser (``src/client/events/offline.ts``)."""

from __future__ import annotations

from dataclasses import dataclass, field

from zapy._transport.node.helpers import find_node_child, get_node_children_by_tag
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int


@dataclass(frozen=True, slots=True)
class WaOfflineThreadPreview:
    """One thread with queued traffic: JID plus newest queued stanza timestamp."""

    jid: str
    timestamp_seconds: int


@dataclass(frozen=True, slots=True)
class WaOfflineThreadReadWatermark:
    """How far up a thread the peer has already read."""

    jid: str
    read_timestamp_seconds: int


@dataclass(frozen=True, slots=True)
class WaOfflinePendingStatusMessages:
    """Status-update backlog still queued behind the offline flush."""

    count: int = 0
    jids: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class WaOfflinePendingNotifications:
    """Notification backlog still queued behind the offline flush."""

    count: int = 0


@dataclass(frozen=True, slots=True)
class WaOfflineThreadMetadataEvent:
    """Which threads have queued traffic, announced before the offline flush.

    Informational only - every listed thread still delivers its stanzas
    normally. All fields but ``threads`` depend on server gating and are
    commonly absent.
    """

    threads: list[WaOfflineThreadPreview] = field(default_factory=list)
    read_watermarks: list[WaOfflineThreadReadWatermark] | None = None
    pending_status_messages: WaOfflinePendingStatusMessages | None = None
    pending_notifications: WaOfflinePendingNotifications | None = None


def _parse_thread_previews(node: BinaryNode) -> list[WaOfflineThreadPreview]:
    previews: list[WaOfflineThreadPreview] = []
    for item in get_node_children_by_tag(node, "item"):
        jid = item.attrs.get("from")
        timestamp_seconds = parse_optional_int(item.attrs.get("t"))
        if not jid or timestamp_seconds is None or timestamp_seconds < 0:
            continue
        previews.append(
            WaOfflineThreadPreview(jid=jid, timestamp_seconds=timestamp_seconds)
        )
    return previews


def _parse_read_watermarks(
    node: BinaryNode,
) -> list[WaOfflineThreadReadWatermark] | None:
    """Keep the highest ``sts`` per JID; non-positive means "no watermark"."""
    watermark_node = find_node_child(node, "watermark")
    if watermark_node is None:
        return None
    highest_by_jid: dict[str, int] = {}
    for item in get_node_children_by_tag(watermark_node, "item"):
        jid = item.attrs.get("from")
        read_timestamp_seconds = parse_optional_int(item.attrs.get("sts"))
        if not jid or read_timestamp_seconds is None or read_timestamp_seconds <= 0:
            continue
        current = highest_by_jid.get(jid)
        if current is None or read_timestamp_seconds > current:
            highest_by_jid[jid] = read_timestamp_seconds
    if not highest_by_jid:
        return None
    return [
        WaOfflineThreadReadWatermark(jid=jid, read_timestamp_seconds=ts)
        for jid, ts in highest_by_jid.items()
    ]


def parse_offline_thread_metadata(node: BinaryNode) -> WaOfflineThreadMetadataEvent:
    """Parse the offline preview manifest out of a ``<thread_metadata>`` bulletin.

    Takes the ``<thread_metadata>`` node, not the enclosing ``<ib>``. Every
    child is optional: a bare node yields an empty ``threads`` list.
    """
    status_node = find_node_child(node, "status_msgs")
    pending_status: WaOfflinePendingStatusMessages | None = None
    if status_node is not None:
        pending_status = WaOfflinePendingStatusMessages(
            count=parse_optional_int(status_node.attrs.get("count")) or 0,
            jids=[
                item.attrs["from"]
                for item in get_node_children_by_tag(status_node, "item")
                if item.attrs.get("from")
            ],
        )
    notifications_node = find_node_child(node, "notifications")
    pending_notifications: WaOfflinePendingNotifications | None = None
    if notifications_node is not None:
        pending_notifications = WaOfflinePendingNotifications(
            count=parse_optional_int(notifications_node.attrs.get("count")) or 0
        )
    return WaOfflineThreadMetadataEvent(
        threads=_parse_thread_previews(node),
        read_watermarks=_parse_read_watermarks(node),
        pending_status_messages=pending_status,
        pending_notifications=pending_notifications,
    )
