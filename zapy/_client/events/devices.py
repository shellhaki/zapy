"""Device-list notification parser (``src/client/events/devices.ts``)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._transport.node.helpers import find_node_child, get_node_children_by_tag
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int

# Mirrors ``DEVICE_NOTIFICATION_ACTIONS`` in the oracle module.
DEVICE_NOTIFICATION_ADD = "add"
DEVICE_NOTIFICATION_REMOVE = "remove"
DEVICE_NOTIFICATION_UPDATE = "update"

_MAX_SAFE_INTEGER = 2**53 - 1
_DEVICE_RE = re.compile(r"^[0-9]+$")


def parse_signal_device_from_jid(jid: str) -> int:
    """Parse the ``:device`` segment of a JID (``0`` when absent).

    Mirrors ``parseSignalAddressFromJid(...).device`` in ``src/protocol/jid.ts``.
    """
    at_index = jid.find("@")
    if at_index == -1:
        raise ValueError(f"invalid jid: {jid}")
    colon_index = jid.find(":")
    if colon_index == -1 or colon_index > at_index:
        return 0
    if colon_index >= at_index - 1:
        raise ValueError(f"invalid jid device: {jid}")
    device_text = jid[colon_index + 1 : at_index]
    if not _DEVICE_RE.match(device_text):
        raise ValueError(f"invalid jid device: {jid}")
    device = int(device_text, 10)
    if device > _MAX_SAFE_INTEGER:
        raise ValueError(f"invalid jid device: {jid}")
    return device


@dataclass(frozen=True, slots=True)
class DeviceNotificationDevice:
    """One device entry of an add/remove notification."""

    device_id: int
    key_index: int | None = None


@dataclass(frozen=True, slots=True)
class DeviceNotification:
    """A ``devices`` add/remove/update notification."""

    action: str
    stanza_id: str
    from_jid: str
    lid: str | None = None
    hash: str | None = None
    devices: list[DeviceNotificationDevice] = field(default_factory=list)


def parse_device_notification(node: BinaryNode) -> DeviceNotification | None:
    """Parse a ``devices`` notification; ``None`` when it has no action child."""
    stanza_id = node.attrs.get("id")
    from_jid = node.attrs.get("from")
    if not stanza_id or not from_jid:
        return None
    remove_node = find_node_child(node, DEVICE_NOTIFICATION_REMOVE)
    add_node = (
        None
        if remove_node is not None
        else find_node_child(node, DEVICE_NOTIFICATION_ADD)
    )
    update_node = (
        None
        if remove_node is not None or add_node is not None
        else find_node_child(node, DEVICE_NOTIFICATION_UPDATE)
    )
    if remove_node is not None:
        action = DEVICE_NOTIFICATION_REMOVE
        action_node: BinaryNode | None = remove_node
    elif add_node is not None:
        action = DEVICE_NOTIFICATION_ADD
        action_node = add_node
    elif update_node is not None:
        action = DEVICE_NOTIFICATION_UPDATE
        action_node = update_node
    else:
        return None

    devices: list[DeviceNotificationDevice] = []
    if action != DEVICE_NOTIFICATION_UPDATE and action_node is not None:
        for device_node in get_node_children_by_tag(
            action_node, WA_NODE_TAGS["DEVICE"]
        ):
            jid_attr = device_node.attrs.get("jid")
            if not jid_attr:
                continue
            try:
                device_id = parse_signal_device_from_jid(jid_attr)
            except ValueError:
                continue
            key_index = parse_optional_int(device_node.attrs.get("key-index"))
            devices.append(
                DeviceNotificationDevice(device_id=device_id, key_index=key_index)
            )

    action_hash: str | None = None
    if action == DEVICE_NOTIFICATION_UPDATE:
        assert action_node is not None
        action_hash = action_node.attrs.get("hash")

    return DeviceNotification(
        action=action,
        stanza_id=stanza_id,
        from_jid=from_jid,
        lid=node.attrs.get("lid"),
        hash=action_hash,
        devices=devices,
    )
