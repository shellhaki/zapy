"""Group IQ builders (mirrors ``src/transport/node/builders/group.ts``)."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Literal

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_XMLNS
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode

# Verbatim ``src/protocol/group.ts``; moves to ``zapy._protocol.group`` once
# that lands (same TEMPORARY pattern as ``zapy._transport.node.builders.message``).
WA_GROUP_MEMBERSHIP_ACTION_TAGS: dict[str, str] = {
    "REQUESTS_ACTION": "membership_requests_action",
    "APPROVE": "approve",
    "REJECT": "reject",
}

WaGroupMemberAddMode = Literal["admin_add", "all_member_add"]
WaGroupMemberLinkMode = Literal["admin_link", "all_member_link"]
WaGroupMemberShareGroupHistoryMode = Literal["admin_share", "all_member_share"]


@dataclass(frozen=True, slots=True)
class BuildCreateGroupIqInput:
    """Inputs for :func:`build_create_group_iq`."""

    subject: str
    participants: list[str] = field(default_factory=list)
    description: str | None = None
    linked_parent_jid: str | None = None
    parent: bool | dict[str, str] | None = None
    allow_non_admin_sub_group_creation: bool = False
    create_general_chat: bool = False


def build_create_group_iq(input: BuildCreateGroupIqInput) -> BinaryNode:
    """Build the ``<create>`` IQ for a group (or community parent)."""
    children: list[BinaryNode] = [
        BinaryNode(tag="participant", attrs={"jid": jid}) for jid in input.participants
    ]
    if input.description:
        children.append(
            BinaryNode(
                tag="description",
                attrs={"id": str(_now_ms())},
                content=[
                    BinaryNode(tag="body", attrs={}, content=input.description),
                ],
            )
        )
    if input.parent is not None:
        parent_attrs: dict[str, str] = {}
        if (
            isinstance(input.parent, dict)
            and input.parent.get("default_membership_approval_mode")
            == "request_required"
        ):
            parent_attrs["default_membership_approval_mode"] = "request_required"
        children.append(BinaryNode(tag="parent", attrs=parent_attrs))
    if input.linked_parent_jid:
        children.append(
            BinaryNode(tag="linked_parent", attrs={"jid": input.linked_parent_jid})
        )
    if input.allow_non_admin_sub_group_creation:
        children.append(BinaryNode(tag="allow_non_admin_sub_group_creation", attrs={}))
    if input.create_general_chat:
        children.append(BinaryNode(tag="create_general_chat", attrs={}))
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.GROUP_SERVER,
        WA_XMLNS["GROUPS"],
        [BinaryNode(tag="create", attrs={"subject": input.subject}, content=children)],
    )


def _now_ms() -> int:
    """Current time in milliseconds (mirrors ``Date.now()``)."""
    return int(time.time() * 1000)


WaGroupParticipantAction = Literal["add", "remove", "promote", "demote"]


def build_group_participant_change_iq(
    *,
    group_jid: str,
    action: WaGroupParticipantAction,
    participants: list[str],
) -> BinaryNode:
    """Build the add/remove/promote/demote participant IQ."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        group_jid,
        WA_XMLNS["GROUPS"],
        [
            BinaryNode(
                tag=action,
                attrs={},
                content=[
                    BinaryNode(tag="participant", attrs={"jid": jid})
                    for jid in participants
                ],
            )
        ],
    )


def build_leave_group_iq(group_jids: list[str]) -> BinaryNode:
    """Build the ``<leave>`` IQ for one or more groups."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.GROUP_SERVER,
        WA_XMLNS["GROUPS"],
        [
            BinaryNode(
                tag="leave",
                attrs={},
                content=[
                    BinaryNode(tag="group", attrs={"id": jid}) for jid in group_jids
                ],
            )
        ],
    )


def build_get_membership_approval_requests_iq(group_jid: str) -> BinaryNode:
    """Build the IQ listing pending membership-approval requests."""
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        group_jid,
        WA_XMLNS["GROUPS"],
        [BinaryNode(tag="membership_approval_requests", attrs={})],
    )


def build_membership_requests_action_iq(
    *,
    group_jid: str,
    approve: list[str] | None = None,
    reject: list[str] | None = None,
) -> BinaryNode:
    """Build the approve/reject membership-requests IQ."""
    approve_list = approve or []
    reject_list = reject or []
    if not approve_list and not reject_list:
        raise ValueError(
            "membership_requests_action requires at least one approve or reject jid"
        )
    children: list[BinaryNode] = []
    if approve_list:
        children.append(
            BinaryNode(
                tag=WA_GROUP_MEMBERSHIP_ACTION_TAGS["APPROVE"],
                attrs={},
                content=[
                    BinaryNode(tag="participant", attrs={"jid": jid})
                    for jid in approve_list
                ],
            )
        )
    if reject_list:
        children.append(
            BinaryNode(
                tag=WA_GROUP_MEMBERSHIP_ACTION_TAGS["REJECT"],
                attrs={},
                content=[
                    BinaryNode(tag="participant", attrs={"jid": jid})
                    for jid in reject_list
                ],
            )
        )
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        group_jid,
        WA_XMLNS["GROUPS"],
        [
            BinaryNode(
                tag=WA_GROUP_MEMBERSHIP_ACTION_TAGS["REQUESTS_ACTION"],
                attrs={},
                content=children,
            )
        ],
    )


def build_cancel_membership_requests_iq(
    *, group_jid: str, participant_jids: list[str]
) -> BinaryNode:
    """Build the IQ cancelling the account's own pending join requests."""
    if not participant_jids:
        raise ValueError("cancel_membership_requests requires at least one participant")
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        group_jid,
        WA_XMLNS["GROUPS"],
        [
            BinaryNode(
                tag="cancel_membership_requests",
                attrs={},
                content=[
                    BinaryNode(tag="participant", attrs={"jid": jid})
                    for jid in participant_jids
                ],
            )
        ],
    )


def _build_set_group_member_mode_iq(
    *, group_jid: str, tag: str, mode: str
) -> BinaryNode:
    """Build a member-mode IQ whose child carries the mode as text."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        group_jid,
        WA_XMLNS["GROUPS"],
        [BinaryNode(tag=tag, attrs={}, content=mode)],
    )


def build_set_group_member_add_mode_iq(
    *, group_jid: str, mode: WaGroupMemberAddMode
) -> BinaryNode:
    """Build the ``<member_add_mode>`` IQ."""
    return _build_set_group_member_mode_iq(
        group_jid=group_jid, tag="member_add_mode", mode=mode
    )


def build_set_group_member_link_mode_iq(
    *, group_jid: str, mode: WaGroupMemberLinkMode
) -> BinaryNode:
    """Build the ``<member_link_mode>`` IQ."""
    return _build_set_group_member_mode_iq(
        group_jid=group_jid, tag="member_link_mode", mode=mode
    )


def build_set_group_member_share_group_history_mode_iq(
    *, group_jid: str, mode: WaGroupMemberShareGroupHistoryMode
) -> BinaryNode:
    """Build the ``<member_share_group_history_mode>`` IQ."""
    return _build_set_group_member_mode_iq(
        group_jid=group_jid, tag="member_share_group_history_mode", mode=mode
    )


def build_set_group_ephemeral_iq(
    *, group_jid: str, expiration_seconds: int, trigger: int | None = None
) -> BinaryNode:
    """Build the ``<ephemeral>`` IQ."""
    attrs: dict[str, str] = {"expiration": str(expiration_seconds)}
    if trigger is not None:
        attrs["trigger"] = str(trigger)
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        group_jid,
        WA_XMLNS["GROUPS"],
        [BinaryNode(tag="ephemeral", attrs=attrs)],
    )


def build_join_linked_group_iq(
    *, group_jid: str, sub_group_jid: str, type: str | None = None
) -> BinaryNode:
    """Build the IQ joining a linked sub-group of a community."""
    attrs: dict[str, str] = {"jid": sub_group_jid}
    if type:
        attrs["type"] = type
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        group_jid,
        WA_XMLNS["GROUPS"],
        [BinaryNode(tag="join_linked_group", attrs=attrs)],
    )
