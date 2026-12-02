"""Port of the group/community cases in ``builders.test.ts``."""

from __future__ import annotations

import pytest

from zapy._protocol.nodes import WA_XMLNS
from zapy._transport.node.builders.community import (
    SubGroupLink,
    build_deactivate_community_iq,
    build_linked_groups_participants_iq,
    build_link_sub_groups_iq,
    build_unlink_sub_groups_iq,
    BuildUnlinkSubGroupsIqInput,
)
from zapy._transport.node.builders.group import (
    BuildCreateGroupIqInput,
    build_cancel_membership_requests_iq,
    build_create_group_iq,
    build_get_membership_approval_requests_iq,
    build_group_participant_change_iq,
    build_join_linked_group_iq,
    build_leave_group_iq,
    build_membership_requests_action_iq,
    build_set_group_ephemeral_iq,
    build_set_group_member_add_mode_iq,
    build_set_group_member_link_mode_iq,
    build_set_group_member_share_group_history_mode_iq,
)
from zapy._transport.types import BinaryNode


def _children(node: BinaryNode) -> list[BinaryNode]:
    assert isinstance(node.content, list)
    return node.content


def test_group_builders_support_create_participant_updates_and_leave() -> None:
    with_description = build_create_group_iq(
        BuildCreateGroupIqInput(
            subject="new group",
            participants=["5511999999999@s.whatsapp.net"],
            description="hello",
        )
    )
    assert with_description.attrs["type"] == "set"
    create_with_description = _children(with_description)[0]
    assert create_with_description.tag == "create"
    assert any(
        entry.tag == "description" for entry in _children(create_with_description)
    )

    without_description = build_create_group_iq(
        BuildCreateGroupIqInput(
            subject="no description",
            participants=["5511888888888@s.whatsapp.net"],
        )
    )
    create_without_description = _children(without_description)[0]
    assert not any(
        entry.tag == "description" for entry in _children(create_without_description)
    )

    participant_change = build_group_participant_change_iq(
        group_jid="1234@g.us",
        action="remove",
        participants=["5511777777777@s.whatsapp.net", "5511666666666@s.whatsapp.net"],
    )
    assert participant_change.attrs["to"] == "1234@g.us"
    remove = _children(participant_change)[0]
    assert remove.tag == "remove"
    assert len(_children(remove)) == 2

    leave = build_leave_group_iq(["1@g.us", "2@g.us"])
    assert leave.attrs["type"] == "set"
    assert _children(leave)[0].tag == "leave"


def test_build_set_group_member_add_mode_iq_shapes_text_content() -> None:
    admin_add = build_set_group_member_add_mode_iq(
        group_jid="120363@g.us", mode="admin_add"
    )
    assert admin_add.attrs["type"] == "set"
    assert admin_add.attrs["to"] == "120363@g.us"
    assert admin_add.attrs["xmlns"] == WA_XMLNS["GROUPS"]
    admin_add_child = _children(admin_add)[0]
    assert admin_add_child.tag == "member_add_mode"
    assert admin_add_child.content == "admin_add"

    all_member = build_set_group_member_add_mode_iq(
        group_jid="120363@g.us", mode="all_member_add"
    )
    assert _children(all_member)[0].content == "all_member_add"


def test_build_set_group_member_link_and_share_modes_shape_iqs() -> None:
    link = build_set_group_member_link_mode_iq(
        group_jid="120363@g.us", mode="admin_link"
    )
    link_child = _children(link)[0]
    assert link_child.tag == "member_link_mode"
    assert link_child.content == "admin_link"

    share = build_set_group_member_share_group_history_mode_iq(
        group_jid="120363@g.us", mode="all_member_share"
    )
    share_child = _children(share)[0]
    assert share_child.tag == "member_share_group_history_mode"
    assert share_child.content == "all_member_share"


def test_build_set_group_ephemeral_iq_shapes_expiration_and_trigger() -> None:
    no_trigger = build_set_group_ephemeral_iq(
        group_jid="120363@g.us", expiration_seconds=86400
    )
    no_trigger_child = _children(no_trigger)[0]
    assert no_trigger_child.tag == "ephemeral"
    assert no_trigger_child.attrs["expiration"] == "86400"
    assert "trigger" not in no_trigger_child.attrs

    with_trigger = build_set_group_ephemeral_iq(
        group_jid="120363@g.us", expiration_seconds=604800, trigger=1
    )
    with_trigger_child = _children(with_trigger)[0]
    assert with_trigger_child.attrs["expiration"] == "604800"
    assert with_trigger_child.attrs["trigger"] == "1"


def test_membership_approval_and_join_linked_group_builders_shape_iqs() -> None:
    listed = build_get_membership_approval_requests_iq("parent@g.us")
    assert listed.attrs["to"] == "parent@g.us"
    assert listed.attrs["type"] == "get"
    assert _children(listed)[0].tag == "membership_approval_requests"

    action = build_membership_requests_action_iq(
        group_jid="parent@g.us",
        approve=["a@s.whatsapp.net"],
        reject=["b@s.whatsapp.net", "c@s.whatsapp.net"],
    )
    action_root = _children(action)[0]
    assert action_root.tag == "membership_requests_action"
    action_children = _children(action_root)
    approve_node = next(n for n in action_children if n.tag == "approve")
    reject_node = next(n for n in action_children if n.tag == "reject")
    assert len(_children(approve_node)) == 1
    assert len(_children(reject_node)) == 2

    with pytest.raises(ValueError, match="approve or reject"):
        build_membership_requests_action_iq(group_jid="p@g.us")

    cancel = build_cancel_membership_requests_iq(
        group_jid="parent@g.us", participant_jids=["x@s.whatsapp.net"]
    )
    assert _children(cancel)[0].tag == "cancel_membership_requests"
    with pytest.raises(ValueError, match="at least one participant"):
        build_cancel_membership_requests_iq(group_jid="p@g.us", participant_jids=[])

    join = build_join_linked_group_iq(
        group_jid="parent@g.us", sub_group_jid="sub@g.us", type="community"
    )
    join_root = _children(join)[0]
    assert join_root.tag == "join_linked_group"
    assert join_root.attrs["jid"] == "sub@g.us"
    assert join_root.attrs["type"] == "community"

    join_no_type = build_join_linked_group_iq(
        group_jid="parent@g.us", sub_group_jid="sub@g.us"
    )
    assert "type" not in _children(join_no_type)[0].attrs


def test_group_create_accepts_community_and_subgroup_options() -> None:
    community = build_create_group_iq(
        BuildCreateGroupIqInput(
            subject="My Community",
            participants=[],
            parent={"default_membership_approval_mode": "request_required"},
            allow_non_admin_sub_group_creation=True,
            create_general_chat=True,
        )
    )
    children = _children(_children(community)[0])
    parent = next(c for c in children if c.tag == "parent")
    assert parent.attrs["default_membership_approval_mode"] == "request_required"
    assert any(c.tag == "allow_non_admin_sub_group_creation" for c in children)
    assert any(c.tag == "create_general_chat" for c in children)

    open_community = build_create_group_iq(
        BuildCreateGroupIqInput(subject="Open", participants=[], parent=True)
    )
    open_parent = next(
        c for c in _children(_children(open_community)[0]) if c.tag == "parent"
    )
    assert "default_membership_approval_mode" not in open_parent.attrs

    subgroup = build_create_group_iq(
        BuildCreateGroupIqInput(
            subject="Sub",
            participants=["5511999999999@s.whatsapp.net"],
            linked_parent_jid="parent@g.us",
        )
    )
    linked_parent = next(
        c for c in _children(_children(subgroup)[0]) if c.tag == "linked_parent"
    )
    assert linked_parent.attrs["jid"] == "parent@g.us"


def test_community_builders_shape_link_unlink_delete_and_participants() -> None:
    link = build_link_sub_groups_iq(
        community_jid="parent@g.us",
        sub_groups=[
            SubGroupLink(jid="a@g.us"),
            SubGroupLink(jid="b@g.us", hidden=True),
        ],
    )
    assert link.attrs["to"] == "parent@g.us"
    assert link.attrs["type"] == "set"
    links = _children(link)[0]
    assert links.tag == "links"
    link_child = _children(links)[0]
    assert link_child.attrs["link_type"] == "sub_group"
    groups = _children(link_child)
    assert len(groups) == 2
    assert groups[0].attrs["jid"] == "a@g.us"
    assert groups[0].content is None
    hidden_children = _children(groups[1])
    assert hidden_children[0].tag == "hidden_group"

    with pytest.raises(ValueError, match="at least one subgroup"):
        build_link_sub_groups_iq(community_jid="p@g.us", sub_groups=[])

    unlink = build_unlink_sub_groups_iq(
        BuildUnlinkSubGroupsIqInput(
            community_jid="parent@g.us",
            sub_group_jids=["a@g.us", "b@g.us"],
            remove_orphaned_members=True,
        )
    )
    unlink_root = _children(unlink)[0]
    assert unlink_root.tag == "unlink"
    assert unlink_root.attrs["unlink_type"] == "sub_group"
    unlink_groups = _children(unlink_root)
    assert unlink_groups[0].attrs["remove_orphaned_members"] == "true"

    unlink_no_orphan = build_unlink_sub_groups_iq(
        BuildUnlinkSubGroupsIqInput(
            community_jid="parent@g.us", sub_group_jids=["x@g.us"]
        )
    )
    no_orphan_group = _children(_children(unlink_no_orphan)[0])[0]
    assert "remove_orphaned_members" not in no_orphan_group.attrs

    deactivate = build_deactivate_community_iq("parent@g.us")
    assert deactivate.attrs["to"] == "parent@g.us"
    assert _children(deactivate)[0].tag == "delete_parent"

    linked_participants = build_linked_groups_participants_iq("parent@g.us")
    assert linked_participants.attrs["type"] == "get"
    assert _children(linked_participants)[0].tag == "linked_groups_participants"
