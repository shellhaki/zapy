"""Community IQ builders (mirrors ``src/transport/node/builders/community.ts``)."""

from __future__ import annotations

from dataclasses import dataclass, field

from zapy._protocol.nodes import WA_IQ_TYPES, WA_XMLNS
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode


@dataclass(frozen=True, slots=True)
class BuildLinkSubGroupsIqInput:
    """Inputs for :func:`build_link_sub_groups_iq`."""

    community_jid: str
    sub_groups: list[dict[str, str | bool]] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class SubGroupLink:
    """One sub-group link entry (``jid`` plus optional ``hidden`` flag)."""

    jid: str
    hidden: bool = False


@dataclass(frozen=True, slots=True)
class BuildUnlinkSubGroupsIqInput:
    """Inputs for :func:`build_unlink_sub_groups_iq`."""

    community_jid: str
    sub_group_jids: list[str] = field(default_factory=list)
    remove_orphaned_members: bool = False


def build_link_sub_groups_iq(
    *, community_jid: str, sub_groups: list[SubGroupLink]
) -> BinaryNode:
    """Build the ``<links><link link_type=sub_group>`` IQ."""
    if not sub_groups:
        raise ValueError("linkSubGroups requires at least one subgroup")
    groups: list[BinaryNode] = []
    for sub in sub_groups:
        if sub.hidden:
            groups.append(
                BinaryNode(
                    tag="group",
                    attrs={"jid": sub.jid},
                    content=[BinaryNode(tag="hidden_group", attrs={})],
                )
            )
        else:
            groups.append(BinaryNode(tag="group", attrs={"jid": sub.jid}))
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        community_jid,
        WA_XMLNS["GROUPS"],
        [
            BinaryNode(
                tag="links",
                attrs={},
                content=[
                    BinaryNode(
                        tag="link",
                        attrs={"link_type": "sub_group"},
                        content=groups,
                    )
                ],
            )
        ],
    )


def build_unlink_sub_groups_iq(input: BuildUnlinkSubGroupsIqInput) -> BinaryNode:
    """Build the ``<unlink unlink_type=sub_group>`` IQ."""
    if not input.sub_group_jids:
        raise ValueError("unlinkSubGroups requires at least one subgroup")
    group_attrs: dict[str, str] = {}
    if input.remove_orphaned_members:
        group_attrs["remove_orphaned_members"] = "true"
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        input.community_jid,
        WA_XMLNS["GROUPS"],
        [
            BinaryNode(
                tag="unlink",
                attrs={"unlink_type": "sub_group"},
                content=[
                    BinaryNode(tag="group", attrs={"jid": jid, **group_attrs})
                    for jid in input.sub_group_jids
                ],
            )
        ],
    )


def build_deactivate_community_iq(community_jid: str) -> BinaryNode:
    """Build the ``<delete_parent>`` community-deactivation IQ."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        community_jid,
        WA_XMLNS["GROUPS"],
        [BinaryNode(tag="delete_parent", attrs={})],
    )


def build_linked_groups_participants_iq(community_jid: str) -> BinaryNode:
    """Build the ``<linked_groups_participants>`` IQ."""
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        community_jid,
        WA_XMLNS["GROUPS"],
        [BinaryNode(tag="linked_groups_participants", attrs={})],
    )
