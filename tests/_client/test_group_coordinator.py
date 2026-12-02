"""Port of ``group-community-coordinator.test.ts``."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pytest

from zapy._client.coordinators.group import (
    WaCommunityCreateOptions,
    WaGroupCoordinator,
    create_group_coordinator,
)
from zapy._transport.types import BinaryNode


class MockQuery:
    """Records ``query_with_context`` calls and replays canned responses."""

    def __init__(self, responses: list[BinaryNode]) -> None:
        self._responses = responses
        self.calls: list[dict[str, Any]] = []

    async def __call__(
        self,
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: Mapping[str, Any] | None = None,
    ) -> BinaryNode:
        index = len(self.calls)
        self.calls.append(
            {
                "context": context,
                "node": node,
                "timeout_ms": timeout_ms,
                "context_data": context_data,
            }
        )
        if index >= len(self._responses):
            raise AssertionError(f"no mock response at index {index}")
        return self._responses[index]


def _children(node: BinaryNode) -> list[BinaryNode]:
    assert isinstance(node.content, list)
    return node.content


def _iq_result(content: list[BinaryNode] | None = None) -> BinaryNode:
    return BinaryNode(tag="iq", attrs={"type": "result", "id": "1"}, content=content)


async def test_create_community_sends_parent_with_request_required_by_default() -> None:
    group_response = BinaryNode(
        tag="iq",
        attrs={"type": "result", "id": "1"},
        content=[
            BinaryNode(
                tag="group",
                attrs={"id": "parent@g.us", "subject": "Comm"},
                content=[
                    BinaryNode(
                        tag="parent",
                        attrs={"default_membership_approval_mode": "request_required"},
                    )
                ],
            )
        ],
    )
    mock = MockQuery([group_response])
    coordinator = create_group_coordinator(mock)

    meta = await coordinator.create_community(
        "Comm", WaCommunityCreateOptions(description="Hi")
    )

    assert meta.is_parent_group is True
    assert meta.is_closed_community is True

    create = _children(mock.calls[0]["node"])[0]
    children = _children(create)
    parent = next(c for c in children if c.tag == "parent")
    assert parent.attrs["default_membership_approval_mode"] == "request_required"
    assert any(c.tag == "description" for c in children)


async def test_create_community_with_open_mode_omits_the_attr() -> None:
    group_response = BinaryNode(
        tag="iq",
        attrs={"type": "result", "id": "1"},
        content=[
            BinaryNode(
                tag="group",
                attrs={"id": "open@g.us"},
                content=[BinaryNode(tag="parent", attrs={})],
            )
        ],
    )
    mock = MockQuery([group_response])
    coordinator = create_group_coordinator(mock)

    await coordinator.create_community(
        "Open", WaCommunityCreateOptions(membership_approval_mode="open")
    )
    create = _children(mock.calls[0]["node"])[0]
    parent = next(c for c in _children(create) if c.tag == "parent")
    assert "default_membership_approval_mode" not in parent.attrs


async def test_link_sub_groups_parses_success_and_per_group_errors() -> None:
    response = _iq_result(
        [
            BinaryNode(
                tag="links",
                attrs={"link_type": "sub_group"},
                content=[
                    BinaryNode(
                        tag="link",
                        attrs={"link_type": "sub_group"},
                        content=[
                            BinaryNode(tag="group", attrs={"jid": "ok@g.us"}),
                            BinaryNode(
                                tag="group",
                                attrs={"jid": "fail@g.us"},
                                content=[
                                    BinaryNode(tag="error", attrs={"code": "403"})
                                ],
                            ),
                        ],
                    )
                ],
            )
        ]
    )
    mock = MockQuery([response])
    coordinator = create_group_coordinator(mock)

    result = await coordinator.link_sub_groups("parent@g.us", ["ok@g.us", "fail@g.us"])
    assert list(result.linked_jids) == ["ok@g.us"]
    assert [(f.jid, f.error) for f in result.failed] == [("fail@g.us", 403)]


async def test_unlink_sub_groups_passes_remove_orphaned_members() -> None:
    response = _iq_result(
        [
            BinaryNode(
                tag="unlink",
                attrs={"unlink_type": "sub_group"},
                content=[BinaryNode(tag="group", attrs={"jid": "a@g.us"})],
            )
        ]
    )
    mock = MockQuery([response])
    coordinator = create_group_coordinator(mock)

    result = await coordinator.unlink_sub_groups(
        "parent@g.us", ["a@g.us"], remove_orphaned_members=True
    )
    assert list(result.unlinked_jids) == ["a@g.us"]
    unlink = _children(mock.calls[0]["node"])[0]
    group_node = _children(unlink)[0]
    assert group_node.attrs["remove_orphaned_members"] == "true"


async def test_deactivate_community_sends_delete_parent() -> None:
    mock = MockQuery([_iq_result()])
    coordinator = create_group_coordinator(mock)
    await coordinator.deactivate_community("parent@g.us")
    root = _children(mock.calls[0]["node"])[0]
    assert root.tag == "delete_parent"


async def test_set_member_add_mode_shapes_iq_with_text_content() -> None:
    mock = MockQuery([_iq_result(), _iq_result()])
    coordinator = create_group_coordinator(mock)

    await coordinator.set_member_add_mode("120363@g.us", "all_member_add")
    await coordinator.set_member_add_mode("120363@g.us", "admin_add")

    assert len(mock.calls) == 2
    assert mock.calls[0]["context"] == "group.setMemberAddMode"
    assert mock.calls[0]["node"].attrs["to"] == "120363@g.us"
    assert mock.calls[0]["node"].attrs["type"] == "set"
    assert mock.calls[0]["node"].attrs["xmlns"] == "w:g2"
    first_child = _children(mock.calls[0]["node"])[0]
    assert first_child.tag == "member_add_mode"
    assert first_child.content == "all_member_add"
    second_child = _children(mock.calls[1]["node"])[0]
    assert second_child.content == "admin_add"


async def test_set_member_link_and_share_modes_shape_iqs() -> None:
    mock = MockQuery([_iq_result(), _iq_result()])
    coordinator = create_group_coordinator(mock)

    await coordinator.set_member_link_mode("120363@g.us", "admin_link")
    await coordinator.set_member_share_group_history_mode(
        "120363@g.us", "all_member_share"
    )

    assert mock.calls[0]["context"] == "group.setMemberLinkMode"
    link_child = _children(mock.calls[0]["node"])[0]
    assert link_child.tag == "member_link_mode"
    assert link_child.content == "admin_link"

    assert mock.calls[1]["context"] == "group.setMemberShareGroupHistoryMode"
    share_child = _children(mock.calls[1]["node"])[0]
    assert share_child.tag == "member_share_group_history_mode"
    assert share_child.content == "all_member_share"


async def test_set_ephemeral_duration_shapes_iq_with_expiration_attr() -> None:
    mock = MockQuery([_iq_result(), _iq_result()])
    coordinator = create_group_coordinator(mock)

    await coordinator.set_ephemeral_duration("120363@g.us", 86400)
    await coordinator.set_ephemeral_duration("120363@g.us", 604800, 1)

    first = _children(mock.calls[0]["node"])[0]
    assert first.tag == "ephemeral"
    assert first.attrs["expiration"] == "86400"
    assert "trigger" not in first.attrs

    second = _children(mock.calls[1]["node"])[0]
    assert second.attrs["expiration"] == "604800"
    assert second.attrs["trigger"] == "1"

    with pytest.raises(ValueError, match="invalid expirationSeconds"):
        await coordinator.set_ephemeral_duration("120363@g.us", -1)
    with pytest.raises(ValueError, match="invalid trigger"):
        await coordinator.set_ephemeral_duration("120363@g.us", 86400, -1)


async def test_set_setting_toggles_new_group_history_and_reports() -> None:
    mock = MockQuery([_iq_result() for _ in range(6)])
    coordinator = create_group_coordinator(mock)

    await coordinator.set_setting("120363@g.us", "group_history", True)
    await coordinator.set_setting("120363@g.us", "group_history", False)
    await coordinator.set_setting("120363@g.us", "allow_admin_reports", True)
    await coordinator.set_setting("120363@g.us", "allow_admin_reports", False)
    await coordinator.set_setting("120363@g.us", "no_frequently_forwarded", True)
    await coordinator.set_setting("120363@g.us", "no_frequently_forwarded", False)

    tags = [_children(call["node"])[0].tag for call in mock.calls]
    assert tags == [
        "group_history",
        "no_group_history",
        "allow_admin_reports",
        "not_allow_admin_reports",
        "no_frequently_forwarded",
        "frequently_forwarded_ok",
    ]


async def test_query_group_invite_info_parses_full_preview() -> None:
    response = _iq_result(
        [
            BinaryNode(
                tag="group",
                attrs={
                    "id": "120363@g.us",
                    "subject": "TESTE",
                    "size": "3",
                    "creation": "1700000000",
                    "s_o": "owner@lid",
                    "s_o_pn": "owner@s.whatsapp.net",
                    "s_t": "1710000000",
                    "addressing_mode": "lid",
                },
                content=[
                    BinaryNode(tag="ephemeral", attrs={"expiration": "86400"}),
                    BinaryNode(
                        tag="participant",
                        attrs={
                            "jid": "a@lid",
                            "phone_number": "a@s.whatsapp.net",
                            "type": "admin",
                        },
                    ),
                    BinaryNode(
                        tag="description",
                        attrs={"id": "D1", "t": "1715000000"},
                        content=[
                            BinaryNode(
                                tag="body",
                                attrs={},
                                content=bytes([114, 101, 103]),
                            )
                        ],
                    ),
                ],
            )
        ]
    )
    mock = MockQuery([response])
    coordinator = create_group_coordinator(mock)

    info = await coordinator.query_group_invite_info("CODE")

    assert info.jid == "120363@g.us"
    assert info.subject == "TESTE"
    assert info.size == 3
    assert info.creation == 1700000000
    assert info.subject_owner == "owner@lid"
    assert info.subject_owner_phone_number == "owner@s.whatsapp.net"
    assert info.subject_time == 1710000000
    assert info.addressing_mode == "lid"
    assert info.ephemeral == 86400
    assert info.desc == "reg"
    assert info.desc_id == "D1"
    assert info.desc_time == 1715000000
    assert len(info.participants) == 1
    assert info.participants[0].jid == "a@lid"
    assert info.participants[0].phone_number == "a@s.whatsapp.net"
    assert info.participants[0].type == "admin"
    assert info.has_pending_membership_request is False


async def test_query_group_invite_info_reports_pending_membership_request() -> None:
    with_request = _iq_result(
        [
            BinaryNode(
                tag="group",
                attrs={"id": "120363422892562379@g.us", "subject": "Approval Group"},
                content=[
                    BinaryNode(tag="membership_approval_mode", attrs={}),
                    BinaryNode(
                        tag="membership_approval_request", attrs={"error": "304"}
                    ),
                ],
            )
        ]
    )
    without_request = _iq_result(
        [
            BinaryNode(
                tag="group",
                attrs={"id": "120363422892562379@g.us", "subject": "Approval Group"},
                content=[BinaryNode(tag="membership_approval_mode", attrs={})],
            )
        ]
    )
    mock = MockQuery([with_request, without_request])
    coordinator = create_group_coordinator(mock)

    pending = await coordinator.query_group_invite_info("CODE")
    not_pending = await coordinator.query_group_invite_info("CODE")

    assert pending.has_pending_membership_request is True
    assert not_pending.has_pending_membership_request is False


async def test_revoke_invite_returns_new_code_and_affected_participants() -> None:
    response_with_affected = _iq_result(
        [
            BinaryNode(tag="invite", attrs={"code": "NEW123"}),
            BinaryNode(
                tag="participant",
                attrs={
                    "jid": "evicted@lid",
                    "error": "404",
                    "phone_number": "evicted@s.whatsapp.net",
                },
            ),
        ]
    )
    response_empty = _iq_result([BinaryNode(tag="invite", attrs={"code": "NEW456"})])
    mock = MockQuery([response_with_affected, response_empty])
    coordinator = create_group_coordinator(mock)

    first = await coordinator.revoke_invite("120363@g.us")
    assert first.code == "NEW123"
    assert len(first.affected_participants) == 1
    assert first.affected_participants[0].jid == "evicted@lid"
    assert first.affected_participants[0].code == 404
    assert first.affected_participants[0].status == "error"
    assert first.affected_participants[0].phone_number == "evicted@s.whatsapp.net"

    second = await coordinator.revoke_invite("120363@g.us")
    assert second.code == "NEW456"
    assert list(second.affected_participants) == []


async def test_participant_action_returns_per_jid_results() -> None:
    response = _iq_result(
        [
            BinaryNode(
                tag="add",
                attrs={},
                content=[
                    BinaryNode(
                        tag="participant",
                        attrs={
                            "jid": "ok@lid",
                            "phone_number": "ok@s.whatsapp.net",
                            "username": "maria",
                        },
                    ),
                    BinaryNode(
                        tag="participant",
                        attrs={"jid": "fail@lid", "error": "403"},
                    ),
                ],
            )
        ]
    )
    mock = MockQuery([response])
    coordinator = create_group_coordinator(mock)

    results = await coordinator.add_participants("120363@g.us", ["ok@lid", "fail@lid"])
    assert len(results) == 2
    assert results[0].jid == "ok@lid"
    assert results[0].status == "ok"
    assert results[0].code == 200
    assert results[0].phone_number == "ok@s.whatsapp.net"
    assert results[0].username == "maria"
    assert results[1].jid == "fail@lid"
    assert results[1].status == "error"
    assert results[1].code == 403


async def test_query_linked_groups_participants_returns_flattened() -> None:
    response = _iq_result(
        [
            BinaryNode(
                tag="linked_groups_participants",
                attrs={},
                content=[
                    BinaryNode(
                        tag="participant",
                        attrs={"jid": "u1@s.whatsapp.net", "type": "admin"},
                    ),
                    BinaryNode(tag="participant", attrs={"jid": "u2@s.whatsapp.net"}),
                ],
            )
        ]
    )
    mock = MockQuery([response])
    coordinator = create_group_coordinator(mock)

    participants = await coordinator.query_linked_groups_participants("parent@g.us")
    assert len(participants) == 2
    assert participants[0].is_admin is True
    assert participants[1].is_admin is False


async def test_set_setting_toggles_allow_non_admin_sub_group_creation() -> None:
    mock = MockQuery([_iq_result(), _iq_result()])
    coordinator = create_group_coordinator(mock)

    await coordinator.set_setting(
        "parent@g.us", "allow_non_admin_sub_group_creation", True
    )
    await coordinator.set_setting(
        "parent@g.us", "allow_non_admin_sub_group_creation", False
    )

    enable_tag = _children(mock.calls[0]["node"])[0].tag
    disable_tag = _children(mock.calls[1]["node"])[0].tag
    assert enable_tag == "allow_non_admin_sub_group_creation"
    assert disable_tag == "not_allow_non_admin_sub_group_creation"


async def test_fetch_sub_groups_parses_default_and_linked_via_mex() -> None:
    seen: list[tuple[str, Mapping[str, Any]]] = []

    async def fake_mex_query(
        op: str, variables: Mapping[str, Any]
    ) -> Mapping[str, Any] | None:
        seen.append((op, variables))
        return {
            "xwa2_group_query_by_id": {
                "default_sub_group": {
                    "id": "announce@g.us",
                    "subject": {"value": "Announcements", "creation_time": 1700000000},
                    "properties": None,
                    "membership_approval_requests": None,
                },
                "sub_groups": {
                    "edges": [
                        {
                            "node": {
                                "id": "sub1@g.us",
                                "subject": {
                                    "value": "Sub 1",
                                    "creation_time": 1700000010,
                                },
                                "properties": {
                                    "general_chat": True,
                                    "membership_approval_mode_enabled": False,
                                    "hidden_group": False,
                                },
                                "membership_approval_requests": {"total_count": 2},
                            }
                        },
                        {
                            "node": {
                                "id": "sub2@g.us",
                                "subject": {
                                    "value": "Sub 2",
                                    "creation_time": 1700000020,
                                },
                                "properties": {
                                    "general_chat": False,
                                    "membership_approval_mode_enabled": True,
                                    "hidden_group": True,
                                },
                                "membership_approval_requests": {"total_count": 0},
                            }
                        },
                    ]
                },
            }
        }

    mock = MockQuery([])
    coordinator = WaGroupCoordinator(query_with_context=mock, mex_query=fake_mex_query)

    result = await coordinator.fetch_sub_groups("parent@g.us")
    assert result.community_jid == "parent@g.us"
    assert result.announcement_group is not None
    assert result.announcement_group.jid == "announce@g.us"
    assert result.announcement_group.default_subgroup is True
    assert len(result.sub_groups) == 2
    assert result.sub_groups[0].general_subgroup is True
    assert result.sub_groups[0].pending_membership_requests == 2
    assert result.sub_groups[1].hidden_subgroup is True
    assert result.sub_groups[1].membership_approval_enabled is True

    assert seen[0][0] == "FetchAllSubgroups"
    assert seen[0][1]["group_id"] == "parent@g.us"
    assert seen[0][1]["query_context"] == "INTERACTIVE"


async def test_fetch_sub_groups_throws_without_mex_transport() -> None:
    mock = MockQuery([])
    coordinator = create_group_coordinator(mock)
    with pytest.raises(ValueError, match="mex transport"):
        await coordinator.fetch_sub_groups("parent@g.us")


async def test_query_group_metadata_extracts_extended_field_set() -> None:
    group_response = BinaryNode(
        tag="iq",
        attrs={"type": "result", "id": "1"},
        content=[
            BinaryNode(
                tag="group",
                attrs={
                    "id": "120363@g.us",
                    "subject": "Sample",
                    "addressing_mode": "lid",
                    "creator": "creator@lid",
                    "creation": "1700000000",
                    "s_t": "1700000010",
                    "s_o": "subjowner@lid",
                    "size": "5",
                },
                content=[
                    BinaryNode(tag="announcement", attrs={}),
                    BinaryNode(tag="no_frequently_forwarded", attrs={}),
                    BinaryNode(tag="incognito", attrs={}),
                    BinaryNode(
                        tag="ephemeral",
                        attrs={"expiration": "604800", "trigger": "4"},
                    ),
                    BinaryNode(
                        tag="membership_approval_mode",
                        attrs={},
                        content=[BinaryNode(tag="group_join", attrs={"state": "on"})],
                    ),
                    BinaryNode(
                        tag="growth_locked",
                        attrs={"type": "invite", "expiration": "1700099999"},
                    ),
                    BinaryNode(tag="appeal_status", attrs={"type": "in_review"}),
                    BinaryNode(tag="appeal_update_time", attrs={"value": "1700000050"}),
                    BinaryNode(tag="evolution_version", attrs={"value": "7"}),
                    BinaryNode(tag="member_add_mode", attrs={}, content="admin_add"),
                    BinaryNode(
                        tag="member_share_group_history_mode",
                        attrs={},
                        content="all_member_share",
                    ),
                    BinaryNode(
                        tag="participant",
                        attrs={
                            "jid": "111@lid",
                            "type": "admin",
                            "phone_number": "5511999999999@s.whatsapp.net",
                            "display_name": "Alice",
                        },
                    ),
                ],
            )
        ],
    )
    mock = MockQuery([group_response])
    coordinator = create_group_coordinator(mock)

    meta = await coordinator.query_group_metadata("120363@g.us")

    assert meta.addressing_mode == "lid"
    assert meta.announce is True
    assert meta.no_frequently_forwarded is True
    assert meta.incognito is True
    assert meta.ephemeral == 604800
    assert meta.ephemeral_trigger == 4
    assert meta.membership_approval_enabled is True
    assert meta.growth_locked_expiration == 1700099999
    assert meta.appeal_status == "in_review"
    assert meta.appeal_update_time == 1700000050
    assert meta.evolution_version == 7
    assert meta.member_add_mode == "admin_add"
    assert meta.member_share_group_history_mode == "all_member_share"
    assert len(meta.participants) == 1
    assert meta.participants[0].phone_number == "5511999999999@s.whatsapp.net"
    assert meta.participants[0].display_name == "Alice"
    assert meta.participants[0].is_admin is True


async def test_query_membership_approval_requests_parses_pending() -> None:
    response = _iq_result(
        [
            BinaryNode(
                tag="membership_approval_requests",
                attrs={},
                content=[
                    BinaryNode(
                        tag="membership_approval_request",
                        attrs={
                            "jid": "requester1@lid",
                            "request_time": "1700000000",
                            "request_method": "invitelink",
                        },
                    ),
                    BinaryNode(
                        tag="membership_approval_request",
                        attrs={
                            "jid": "requester2@lid",
                            "requestor": "inviter@lid",
                            "requestor_pn": "5511000000000@s.whatsapp.net",
                            "request_time": "1700000005",
                        },
                    ),
                ],
            )
        ]
    )
    mock = MockQuery([response])
    coordinator = create_group_coordinator(mock)

    requests = await coordinator.query_membership_approval_requests("parent@g.us")
    assert len(requests) == 2
    assert requests[0].jid == "requester1@lid"
    assert requests[0].request_method == "invitelink"
    assert requests[1].requestor == "inviter@lid"
    assert requests[1].requestor_phone == "5511000000000@s.whatsapp.net"
    assert requests[1].request_time == 1700000005


async def test_approve_reject_cancel_and_join_linked_group_stanza_shapes() -> None:
    mock = MockQuery([_iq_result(), _iq_result(), _iq_result(), _iq_result()])
    coordinator = create_group_coordinator(mock)

    await coordinator.approve_membership_requests("parent@g.us", ["a@lid"])
    await coordinator.reject_membership_requests("parent@g.us", ["b@lid"])
    await coordinator.cancel_membership_requests("parent@g.us", ["c@lid"])
    await coordinator.join_linked_group("parent@g.us", "sub@g.us")

    approve_root = _children(mock.calls[0]["node"])[0]
    assert approve_root.tag == "membership_requests_action"
    approve_child = next(c for c in _children(approve_root) if c.tag == "approve")
    assert _children(approve_child)[0].attrs["jid"] == "a@lid"

    reject_root = _children(mock.calls[1]["node"])[0]
    reject_child = next(c for c in _children(reject_root) if c.tag == "reject")
    assert _children(reject_child)[0].attrs["jid"] == "b@lid"

    cancel_root = _children(mock.calls[2]["node"])[0]
    assert cancel_root.tag == "cancel_membership_requests"
    assert _children(cancel_root)[0].attrs["jid"] == "c@lid"

    join_root = _children(mock.calls[3]["node"])[0]
    assert join_root.tag == "join_linked_group"
    assert join_root.attrs["jid"] == "sub@g.us"


async def test_query_invite_code_sends_get_invite_stanza() -> None:
    mock = MockQuery(
        [_iq_result([BinaryNode(tag="invite", attrs={"code": "ABC123code"})])]
    )
    coordinator = create_group_coordinator(mock)

    code = await coordinator.query_invite_code("120363@g.us")
    assert code == "ABC123code"
    assert mock.calls[0]["node"].attrs["type"] == "get"
    assert mock.calls[0]["node"].attrs["to"] == "120363@g.us"
    assert _children(mock.calls[0]["node"])[0].tag == "invite"


async def test_query_invite_code_throws_without_code() -> None:
    mock = MockQuery([_iq_result([BinaryNode(tag="invite", attrs={})])])
    coordinator = create_group_coordinator(mock)

    with pytest.raises(ValueError, match="missing invite code"):
        await coordinator.query_invite_code("120363@g.us")


_JOIN_CODE = "AbCdEf123456"


def _join_group_response() -> BinaryNode:
    return _iq_result(
        [BinaryNode(tag="group", attrs={"jid": "120363111111111111@g.us"})]
    )


def _join_pending_response(jid: str | None = None) -> BinaryNode:
    return _iq_result(
        [
            BinaryNode(
                tag="membership_approval_request",
                attrs={} if jid is None else {"jid": jid},
            )
        ]
    )


async def test_join_group_via_link_returns_joined_group_jid() -> None:
    mock = MockQuery([_join_group_response()])
    coordinator = create_group_coordinator(mock)

    result = await coordinator.join_group_via_link(_JOIN_CODE)

    assert result.status == "joined"
    assert result.group_jid == "120363111111111111@g.us"

    sent = mock.calls[0]["node"]
    assert sent.attrs["type"] == "set"
    assert sent.attrs["to"] == "g.us"
    invite = _children(sent)[0]
    assert invite.tag == "invite"
    assert invite.attrs["code"] == _JOIN_CODE


async def test_join_group_via_link_returns_pending_when_approval_required() -> None:
    mock = MockQuery([_join_pending_response("120363422892562379@g.us")])
    coordinator = create_group_coordinator(mock)

    result = await coordinator.join_group_via_link(_JOIN_CODE)

    assert result.status == "pending"
    assert result.group_jid == "120363422892562379@g.us"


async def test_join_group_via_link_throws_without_approval_jid() -> None:
    mock = MockQuery([_join_pending_response()])
    coordinator = create_group_coordinator(mock)

    with pytest.raises(ValueError, match="no jid"):
        await coordinator.join_group_via_link(_JOIN_CODE)


async def test_join_group_via_link_throws_without_group_jid() -> None:
    mock = MockQuery([_iq_result([BinaryNode(tag="group", attrs={})])])
    coordinator = create_group_coordinator(mock)

    with pytest.raises(ValueError, match="group in join response has no jid"):
        await coordinator.join_group_via_link(_JOIN_CODE)


async def test_join_group_via_link_throws_without_group_or_approval() -> None:
    mock = MockQuery([_iq_result()])
    coordinator = create_group_coordinator(mock)

    with pytest.raises(ValueError, match="expected <group> or"):
        await coordinator.join_group_via_link(_JOIN_CODE)


async def test_join_group_via_invite_returns_metadata() -> None:
    mock = MockQuery([_join_group_response()])
    coordinator = create_group_coordinator(mock)

    meta = await coordinator.join_group_via_invite(_JOIN_CODE)

    assert meta.jid == "120363111111111111@g.us"
