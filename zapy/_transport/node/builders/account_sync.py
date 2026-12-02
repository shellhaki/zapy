"""Account-sync node builders (mirrors ``builders/account-sync.ts``)."""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._transport.node.builders.usync import (
    BuildUsyncIqInput,
    BuildUsyncUserNodeInput,
    build_usync_iq,
)
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode

# Verbatim ``src/protocol/usync.ts`` (context used by the account sync query).
WA_USYNC_CONTEXT_NOTIFICATION: str = "notification"


def build_account_devices_sync_iq(user_jids: list[str], sid: str) -> BinaryNode:
    """Build the ``<devices version=2>`` usync query for account sync."""
    return build_usync_iq(
        BuildUsyncIqInput(
            sid=sid,
            query_protocol_nodes=(
                BinaryNode(tag=WA_NODE_TAGS["DEVICES"], attrs={"version": "2"}),
            ),
            users=tuple(BuildUsyncUserNodeInput(jid=jid) for jid in user_jids),
            context=WA_USYNC_CONTEXT_NOTIFICATION,
        )
    )


def build_account_picture_sync_iq(me_jid: str) -> BinaryNode:
    """Build the own-profile picture URL query (targeted at ``me``)."""
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["PROFILE_PICTURE"],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["PICTURE"],
                attrs={"type": "image", "query": "url"},
            )
        ],
        attrs={"target": me_jid},
    )


def build_account_blocklist_sync_iq() -> BinaryNode:
    """Build the blocklist read IQ used during account sync."""
    return build_iq_node(
        WA_IQ_TYPES["GET"], _defaults.HOST_DOMAIN, WA_XMLNS["BLOCKLIST"]
    )


def build_list_participating_groups_iq() -> BinaryNode:
    """Build the participating-groups (with participants + description) query."""
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        _defaults.GROUP_SERVER,
        WA_XMLNS["GROUPS"],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["PARTICIPATING"],
                attrs={},
                content=[
                    BinaryNode(tag=WA_NODE_TAGS["PARTICIPANTS"], attrs={}),
                    BinaryNode(tag=WA_NODE_TAGS["DESCRIPTION"], attrs={}),
                ],
            )
        ],
    )


def build_newsletter_metadata_sync_iq() -> BinaryNode:
    """Build the ``my_addons`` newsletter metadata query (first page)."""
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["NEWSLETTER"],
        [BinaryNode(tag="my_addons", attrs={"limit": "1"})],
    )


@dataclass(frozen=True, slots=True)
class WaDirtyBit:
    """One dirty-bits ``clean`` entry: collection type plus timestamp."""

    type: str = ""
    timestamp: int = 0


def build_clear_dirty_bits_iq(dirty_bits: list[WaDirtyBit]) -> BinaryNode:
    """Build the dirty-bits ``clean`` acknowledgement IQ."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["DIRTY_BITS"],
        [
            BinaryNode(
                tag="clean",
                attrs={"type": bit.type, "timestamp": str(bit.timestamp)},
            )
            for bit in dirty_bits
        ],
    )


__all__ = [
    "WA_USYNC_CONTEXT_NOTIFICATION",
    "WaDirtyBit",
    "build_account_blocklist_sync_iq",
    "build_account_devices_sync_iq",
    "build_account_picture_sync_iq",
    "build_clear_dirty_bits_iq",
    "build_list_participating_groups_iq",
    "build_newsletter_metadata_sync_iq",
]
