"""Group and community coordinator
(mirrors ``src/client/coordinators/WaGroupCoordinator.ts``).

TEMPORARY (sibling layers not yet ported): ``WA_GROUP_PARTICIPANT_TYPES``,
``WA_GROUP_MEMBERSHIP_ACTION_TAGS`` and ``WA_GROUP_NOTIFICATION_TAGS`` are
verbatim copies of ``src/protocol/group.ts`` / ``src/protocol/notification.ts``.
They move to ``zapy._protocol`` once it lands; the call sites already match the
canonical shapes.
"""

from __future__ import annotations

import math
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from zapy._client.events.group import parse_participants
from zapy._message.messaging import WA_ADDRESSING_MODES, parse_jid_full
from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._transport.node.builders.account_sync import (
    build_list_participating_groups_iq,
)
from zapy._transport.node.builders.community import (
    BuildUnlinkSubGroupsIqInput,
    SubGroupLink,
    build_deactivate_community_iq,
    build_linked_groups_participants_iq,
    build_link_sub_groups_iq,
    build_unlink_sub_groups_iq,
)
from zapy._transport.node.builders.group import (
    BuildCreateGroupIqInput,
    WaGroupMemberAddMode,
    WaGroupMemberLinkMode,
    WaGroupMemberShareGroupHistoryMode,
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
from zapy._transport.node.helpers import (
    find_node_child,
    get_node_children_by_tag,
    get_node_children_by_tag_from_children,
    get_node_text_content,
    has_node_child,
)
from zapy._transport.node.query import assert_iq_result, build_iq_node
from zapy._transport.types import BinaryNode

# Verbatim ``src/protocol/group.ts``.
WA_GROUP_PARTICIPANT_TYPES: dict[str, str] = {
    "SUPERADMIN": "superadmin",
    "ADMIN": "admin",
    "REGULAR": "participant",
}

# Verbatim ``src/protocol/notification.ts`` (rows used by group settings).
WA_GROUP_NOTIFICATION_TAGS: dict[str, str] = {
    "ANNOUNCEMENT": "announcement",
    "NOT_ANNOUNCEMENT": "not_announcement",
    "LOCKED": "locked",
    "UNLOCKED": "unlocked",
    "EPHEMERAL": "ephemeral",
    "NOT_EPHEMERAL": "not_ephemeral",
    "MEMBERSHIP_APPROVAL_MODE": "membership_approval_mode",
    "ALLOW_NON_ADMIN_SUB_GROUP_CREATION": "allow_non_admin_sub_group_creation",
    "NOT_ALLOW_NON_ADMIN_SUB_GROUP_CREATION": (
        "not_allow_non_admin_sub_group_creation"
    ),
    "GROUP_HISTORY": "group_history",
    "NO_GROUP_HISTORY": "no_group_history",
    "ALLOW_ADMIN_REPORTS": "allow_admin_reports",
    "NOT_ALLOW_ADMIN_REPORTS": "not_allow_admin_reports",
    "NO_FREQUENTLY_FORWARDED": "no_frequently_forwarded",
    "FREQUENTLY_FORWARDED_OK": "frequently_forwarded_ok",
}

WaGroupSetting = Literal[
    "announcement",
    "restrict",
    "ephemeral",
    "membership_approval_mode",
    "allow_non_admin_sub_group_creation",
    "group_history",
    "allow_admin_reports",
    "no_frequently_forwarded",
]

WaParticipantActionStatus = Literal["ok", "error"]


@dataclass(frozen=True, slots=True)
class WaGroupParticipant:
    """One group member with its admin flags and addressing aliases."""

    jid: str
    type: str
    is_admin: bool
    is_super_admin: bool
    lid: str | None = None
    phone_number: str | None = None
    display_name: str | None = None
    username: str | None = None
    expiration_seconds: int | None = None


@dataclass(frozen=True, slots=True)
class WaGroupMetadata:
    """Full metadata for a group (mirrors ``WaGroupMetadata``)."""

    jid: str
    subject: str
    restrict: bool
    announce: bool
    is_parent_group: bool
    is_closed_community: bool
    default_subgroup: bool
    general_subgroup: bool
    hidden_subgroup: bool
    allow_non_admin_sub_group_creation: bool
    membership_approval_enabled: bool
    no_frequently_forwarded: bool
    support: bool
    suspended: bool
    incognito: bool
    allow_admin_reports: bool
    auto_add_disabled: bool
    group_history: bool
    capi: bool
    group_safety_check: bool
    participant_label_enabled: bool
    limit_sharing_enabled: bool
    participants: tuple[WaGroupParticipant, ...] = ()
    subject_owner: str | None = None
    subject_owner_phone_number: str | None = None
    subject_owner_username: str | None = None
    subject_time: int | None = None
    owner: str | None = None
    owner_phone_number: str | None = None
    owner_username: str | None = None
    owner_country_code: str | None = None
    creation: int | None = None
    desc: str | None = None
    desc_id: str | None = None
    desc_owner: str | None = None
    desc_time: int | None = None
    ephemeral: int | None = None
    ephemeral_trigger: int | None = None
    size: int | None = None
    addressing_mode: Literal["lid", "pn"] | None = None
    evolution_version: int | None = None
    member_add_mode: str | None = None
    member_link_mode: str | None = None
    member_share_group_history_mode: str | None = None
    growth_locked_expiration: int | None = None
    appeal_status: Literal["approved", "in_review", "none", "rejected"] | None = None
    appeal_update_time: int | None = None
    linked_parent_jid: str | None = None


@dataclass(frozen=True, slots=True)
class WaGroupJoinViaLinkResult:
    """Outcome of joining a group via invite code."""

    status: Literal["joined", "pending"]
    group_jid: str


@dataclass(frozen=True, slots=True)
class WaMembershipRequest:
    """One pending membership-approval request."""

    jid: str
    request_time: int = 0
    requestor: str | None = None
    requestor_phone: str | None = None
    requestor_username: str | None = None
    parent_group_jid: str | None = None
    request_method: str | None = None


@dataclass(frozen=True, slots=True)
class WaGroupCreateOptions:
    """Options for :meth:`WaGroupCoordinator.create_group`."""

    description: str | None = None
    linked_parent_jid: str | None = None


@dataclass(frozen=True, slots=True)
class WaCommunityCreateOptions:
    """Options for :meth:`WaGroupCoordinator.create_community`."""

    description: str | None = None
    membership_approval_mode: Literal["open", "request_required"] | None = None
    allow_non_admin_sub_group_creation: bool | None = None
    create_general_chat: bool | None = None


@dataclass(frozen=True, slots=True)
class WaCommunitySubGroupResult:
    """Per-sub-group outcome of a link/unlink call."""

    jid: str
    error: int | None = None


@dataclass(frozen=True, slots=True)
class WaLinkSubGroupsResult:
    """Outcome of linking sub-groups to a community."""

    linked_jids: tuple[str, ...] = ()
    failed: tuple[WaCommunitySubGroupResult, ...] = ()


@dataclass(frozen=True, slots=True)
class WaUnlinkSubGroupsResult:
    """Outcome of unlinking sub-groups from a community."""

    unlinked_jids: tuple[str, ...] = ()
    failed: tuple[WaCommunitySubGroupResult, ...] = ()


@dataclass(frozen=True, slots=True)
class WaCommunitySubGroup:
    """One sub-group (or announcement group) of a community."""

    jid: str
    default_subgroup: bool = False
    subject: str | None = None
    subject_time: int | None = None
    general_subgroup: bool = False
    hidden_subgroup: bool = False
    membership_approval_enabled: bool = False
    pending_membership_requests: int = 0


@dataclass(frozen=True, slots=True)
class WaCommunitySubGroupsResult:
    """Sub-groups plus announcement group of a community."""

    community_jid: str
    announcement_group: WaCommunitySubGroup | None = None
    sub_groups: tuple[WaCommunitySubGroup, ...] = ()


@dataclass(frozen=True, slots=True)
class WaCommunitySubGroupSuggestion:
    """One suggested sub-group for a community."""

    jid: str
    subject: str | None = None
    description: str | None = None
    creator: str | None = None
    creation_time: int | None = None
    participant_count: int | None = None
    is_existing_group: bool = False
    hidden_group: bool = False


@dataclass(frozen=True, slots=True)
class WaGroupSuspensionAppealResult:
    """Outcome of a group-suspension appeal."""

    success: bool
    response_code: str | None = None
    error_message: str | None = None
    appeal_creation_time: int | None = None


@dataclass(frozen=True, slots=True)
class WaGroupInviteParticipantSample:
    """One trimmed participant entry of an invite preview."""

    jid: str
    phone_number: str | None = None
    type: str | None = None


@dataclass(frozen=True, slots=True)
class GroupCommons:
    """Fields shared by full metadata and invite previews."""

    jid: str
    subject: str
    membership_approval_enabled: bool = False
    size: int | None = None
    creation: int | None = None
    subject_owner: str | None = None
    subject_owner_phone_number: str | None = None
    subject_owner_username: str | None = None
    subject_time: int | None = None
    addressing_mode: Literal["lid", "pn"] | None = None
    desc: str | None = None
    desc_id: str | None = None
    desc_owner: str | None = None
    desc_time: int | None = None
    ephemeral: int | None = None
    ephemeral_trigger: int | None = None
    linked_parent_jid: str | None = None


@dataclass(frozen=True, slots=True)
class WaGroupInviteInfo(GroupCommons):
    """Preview of a group behind an invite code."""

    hidden_group: bool = False
    default_subgroup: bool = False
    general_chat: bool = False
    has_capi: bool = False
    has_pending_membership_request: bool = False
    participants: tuple[WaGroupInviteParticipantSample, ...] = ()


@dataclass(frozen=True, slots=True)
class WaParticipantActionResult:
    """Per-JID outcome of a participant add/remove/promote/demote."""

    jid: str
    status: WaParticipantActionStatus
    code: int
    raw: BinaryNode = field(compare=False)
    phone_number: str | None = None
    username: str | None = None


@dataclass(frozen=True, slots=True)
class WaRevokeInviteResult:
    """Fresh invite code plus participants affected by the rotation."""

    code: str
    affected_participants: tuple[WaParticipantActionResult, ...] = ()


WaGroupParticipantChangeAction = Literal["add", "remove", "promote", "demote"]

_MexQueryFn = Callable[[str, Mapping[str, Any]], Awaitable[Mapping[str, Any] | None]]

_APPEAL_STATUSES = frozenset({"approved", "in_review", "none", "rejected"})

_SETTING_TAGS: dict[WaGroupSetting, dict[str, str]] = {
    "announcement": {
        "on": WA_GROUP_NOTIFICATION_TAGS["ANNOUNCEMENT"],
        "off": WA_GROUP_NOTIFICATION_TAGS["NOT_ANNOUNCEMENT"],
    },
    "restrict": {
        "on": WA_GROUP_NOTIFICATION_TAGS["LOCKED"],
        "off": WA_GROUP_NOTIFICATION_TAGS["UNLOCKED"],
    },
    "ephemeral": {
        "on": WA_GROUP_NOTIFICATION_TAGS["EPHEMERAL"],
        "off": WA_GROUP_NOTIFICATION_TAGS["NOT_EPHEMERAL"],
    },
    "membership_approval_mode": {
        "on": WA_GROUP_NOTIFICATION_TAGS["MEMBERSHIP_APPROVAL_MODE"],
        "off": WA_GROUP_NOTIFICATION_TAGS["MEMBERSHIP_APPROVAL_MODE"],
    },
    "allow_non_admin_sub_group_creation": {
        "on": WA_GROUP_NOTIFICATION_TAGS["ALLOW_NON_ADMIN_SUB_GROUP_CREATION"],
        "off": WA_GROUP_NOTIFICATION_TAGS["NOT_ALLOW_NON_ADMIN_SUB_GROUP_CREATION"],
    },
    "group_history": {
        "on": WA_GROUP_NOTIFICATION_TAGS["GROUP_HISTORY"],
        "off": WA_GROUP_NOTIFICATION_TAGS["NO_GROUP_HISTORY"],
    },
    "allow_admin_reports": {
        "on": WA_GROUP_NOTIFICATION_TAGS["ALLOW_ADMIN_REPORTS"],
        "off": WA_GROUP_NOTIFICATION_TAGS["NOT_ALLOW_ADMIN_REPORTS"],
    },
    "no_frequently_forwarded": {
        "on": WA_GROUP_NOTIFICATION_TAGS["NO_FREQUENTLY_FORWARDED"],
        "off": WA_GROUP_NOTIFICATION_TAGS["FREQUENTLY_FORWARDED_OK"],
    },
}


def _try_as_number(value: Any) -> int | float | None:
    """Return ``value`` as a number, else ``None`` (verbatim ``tryAsNumber``)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        normalized = value.strip()
        if not normalized:
            return None
        try:
            parsed = float(normalized)
        except ValueError:
            return None
        return parsed if math.isfinite(parsed) else None
    return None


def _try_as_string(value: Any) -> str | None:
    """Return non-empty ``value`` when it is a string, else ``None``."""
    return value if isinstance(value, str) and len(value) > 0 else None


def _try_as_record(value: Any) -> dict[str, Any] | None:
    """Return ``value`` when it is a mapping, else ``None``."""
    return dict(value) if isinstance(value, Mapping) else None


def _format_validation_value(value: Any) -> str:
    """Render a rejected numeric input like the TS template does."""
    if isinstance(value, float):
        if math.isnan(value):
            return "NaN"
        if math.isinf(value):
            return "Infinity" if value > 0 else "-Infinity"
    return str(value)


def parse_group_participants(node: BinaryNode) -> list[WaGroupParticipant]:
    """Parse the participant list of a group/metadata container node."""
    parsed = parse_participants(node)
    participants: list[WaGroupParticipant] = []
    for entry in parsed:
        if not entry.jid:
            continue
        participant_type = entry.role or WA_GROUP_PARTICIPANT_TYPES["REGULAR"]
        participants.append(
            WaGroupParticipant(
                jid=entry.jid,
                type=participant_type,
                is_admin=participant_type
                in (
                    WA_GROUP_PARTICIPANT_TYPES["ADMIN"],
                    WA_GROUP_PARTICIPANT_TYPES["SUPERADMIN"],
                ),
                is_super_admin=participant_type
                == WA_GROUP_PARTICIPANT_TYPES["SUPERADMIN"],
                lid=entry.lid_jid,
                phone_number=entry.phone_jid,
                display_name=entry.display_name,
                username=entry.username,
                expiration_seconds=entry.expiration_seconds,
            )
        )
    return participants


def find_group_target(node: BinaryNode) -> BinaryNode:
    """Return ``node`` itself or its ``<group>`` child, else raise."""
    if node.tag == WA_NODE_TAGS["GROUP"]:
        return node
    group_node = find_node_child(node, WA_NODE_TAGS["GROUP"])
    if group_node is None:
        raise ValueError(f"expected <group> node in response, got <{node.tag}>")
    return group_node


def parse_group_commons(target: BinaryNode) -> GroupCommons:
    """Parse the metadata fields shared by groups and invite previews."""
    attrs = target.attrs
    desc_node = find_node_child(target, WA_NODE_TAGS["DESCRIPTION"])
    desc_body = find_node_child(desc_node, WA_NODE_TAGS["BODY"]) if desc_node else None
    desc = get_node_text_content(desc_body) if desc_body is not None else None
    ephemeral_node = find_node_child(target, WA_NODE_TAGS["EPHEMERAL"])
    parent_node = find_node_child(target, "parent")
    linked_parent_node = find_node_child(target, "linked_parent")
    membership_approval_node = find_node_child(
        target, WA_NODE_TAGS["MEMBERSHIP_APPROVAL_MODE"]
    )
    group_join_node = (
        find_node_child(membership_approval_node, WA_NODE_TAGS["GROUP_JOIN"])
        if membership_approval_node is not None
        else None
    )
    addressing_mode_raw = attrs.get("addressing_mode")
    addressing_mode: Literal["lid", "pn"] | None = None
    if addressing_mode_raw == WA_ADDRESSING_MODES["LID"]:
        addressing_mode = WA_ADDRESSING_MODES["LID"]  # type: ignore[assignment]
    elif addressing_mode_raw == WA_ADDRESSING_MODES["PN"]:
        addressing_mode = WA_ADDRESSING_MODES["PN"]  # type: ignore[assignment]
    raw_jid = attrs.get("id") or attrs.get("jid") or ""
    jid = (
        f"{raw_jid}@{_defaults.GROUP_SERVER}"
        if raw_jid and "@" not in raw_jid
        else raw_jid
    )
    return GroupCommons(
        jid=jid,
        subject=attrs.get("subject", ""),
        size=int(attrs["size"]) if attrs.get("size") else None,
        creation=int(attrs["creation"]) if attrs.get("creation") else None,
        subject_owner=attrs.get("s_o") or attrs.get("subject_owner"),
        subject_owner_phone_number=attrs.get("s_o_pn"),
        subject_owner_username=attrs.get("s_o_username"),
        subject_time=int(attrs["s_t"]) if attrs.get("s_t") else None,
        addressing_mode=addressing_mode,
        desc=desc,
        desc_id=desc_node.attrs.get("id") if desc_node is not None else None,
        desc_owner=desc_node.attrs.get("participant")
        if desc_node is not None
        else None,
        desc_time=(
            int(desc_node.attrs["t"])
            if desc_node is not None and desc_node.attrs.get("t")
            else None
        ),
        ephemeral=(
            int(ephemeral_node.attrs["expiration"])
            if ephemeral_node is not None and ephemeral_node.attrs.get("expiration")
            else None
        ),
        ephemeral_trigger=(
            int(ephemeral_node.attrs["trigger"])
            if ephemeral_node is not None and ephemeral_node.attrs.get("trigger")
            else None
        ),
        linked_parent_jid=(
            linked_parent_node.attrs.get("jid")
            if linked_parent_node is not None
            else parent_node.attrs.get("jid")
            if parent_node is not None
            else None
        ),
        membership_approval_enabled=(
            group_join_node.attrs.get("state") == "on"
            if group_join_node is not None
            else False
        ),
    )


def parse_group_metadata(node: BinaryNode) -> WaGroupMetadata:
    """Parse full group metadata from an IQ result (or ``<group>`` node)."""
    target = find_group_target(node)
    attrs = target.attrs
    commons = parse_group_commons(target)
    appeal_status: Literal["approved", "in_review", "none", "rejected"] | None = None
    appeal_status_node = find_node_child(target, "appeal_status")
    appeal_status_raw = (
        appeal_status_node.attrs.get("type") if appeal_status_node is not None else None
    )
    if appeal_status_raw is not None and appeal_status_raw in _APPEAL_STATUSES:
        appeal_status = appeal_status_raw  # type: ignore[assignment]
    parent_node = find_node_child(target, "parent")
    growth_locked_node = find_node_child(target, "growth_locked")
    appeal_update_time_node = find_node_child(target, "appeal_update_time")
    evolution_version_node = find_node_child(target, "evolution_version")
    member_add_mode_node = find_node_child(target, "member_add_mode")
    member_link_mode_node = find_node_child(target, "member_link_mode")
    member_share_node = find_node_child(target, "member_share_group_history_mode")
    return WaGroupMetadata(
        jid=commons.jid,
        subject=commons.subject,
        size=commons.size,
        creation=commons.creation,
        subject_owner=commons.subject_owner,
        subject_owner_phone_number=commons.subject_owner_phone_number,
        subject_owner_username=commons.subject_owner_username,
        subject_time=commons.subject_time,
        addressing_mode=commons.addressing_mode,
        desc=commons.desc,
        desc_id=commons.desc_id,
        desc_owner=commons.desc_owner,
        desc_time=commons.desc_time,
        ephemeral=commons.ephemeral,
        ephemeral_trigger=commons.ephemeral_trigger,
        linked_parent_jid=commons.linked_parent_jid,
        membership_approval_enabled=commons.membership_approval_enabled,
        owner=attrs.get("creator") or attrs.get("owner"),
        owner_phone_number=attrs.get("creator_pn"),
        owner_username=attrs.get("creator_username"),
        owner_country_code=attrs.get("creator_country_code"),
        restrict=has_node_child(target, WA_NODE_TAGS["LOCKED"]),
        announce=has_node_child(target, WA_NODE_TAGS["ANNOUNCEMENT"]),
        is_parent_group=parent_node is not None,
        is_closed_community=(
            parent_node.attrs.get("default_membership_approval_mode")
            == "request_required"
            if parent_node is not None
            else False
        ),
        default_subgroup=has_node_child(target, "default_sub_group"),
        general_subgroup=has_node_child(target, "general_chat"),
        hidden_subgroup=has_node_child(target, "hidden_group"),
        allow_non_admin_sub_group_creation=has_node_child(
            target, "allow_non_admin_sub_group_creation"
        ),
        no_frequently_forwarded=has_node_child(target, "no_frequently_forwarded"),
        support=has_node_child(target, "support"),
        suspended=has_node_child(target, "suspended"),
        incognito=has_node_child(target, "incognito"),
        allow_admin_reports=has_node_child(target, "allow_admin_reports"),
        auto_add_disabled=has_node_child(target, "auto_add_disabled"),
        group_history=has_node_child(target, "group_history"),
        capi=has_node_child(target, "capi"),
        group_safety_check=has_node_child(target, "group_safety_check"),
        participant_label_enabled=has_node_child(target, "participant_label_enabled"),
        limit_sharing_enabled=has_node_child(target, "limit_sharing_enabled"),
        evolution_version=(
            int(evolution_version_node.attrs["value"])
            if evolution_version_node is not None
            and evolution_version_node.attrs.get("value")
            else None
        ),
        member_add_mode=(
            get_node_text_content(member_add_mode_node)
            if member_add_mode_node is not None
            else None
        ),
        member_link_mode=(
            get_node_text_content(member_link_mode_node)
            if member_link_mode_node is not None
            else None
        ),
        member_share_group_history_mode=(
            get_node_text_content(member_share_node)
            if member_share_node is not None
            else None
        ),
        growth_locked_expiration=(
            int(growth_locked_node.attrs["expiration"])
            if growth_locked_node is not None
            and growth_locked_node.attrs.get("expiration")
            else None
        ),
        appeal_status=appeal_status,
        appeal_update_time=(
            int(appeal_update_time_node.attrs["value"])
            if appeal_update_time_node is not None
            and appeal_update_time_node.attrs.get("value")
            else None
        ),
        participants=tuple(parse_group_participants(target)),
    )


def parse_participant_action_result(
    node: BinaryNode,
) -> WaParticipantActionResult | None:
    """Parse one ``<participant>`` outcome node (``None`` without a JID)."""
    jid = node.attrs.get("jid")
    if not jid:
        return None
    error_code = node.attrs.get("error")
    code = int(error_code) if error_code else 200
    return WaParticipantActionResult(
        jid=jid,
        status="ok" if 200 <= code < 300 else "error",
        code=code,
        phone_number=node.attrs.get("phone_number"),
        username=node.attrs.get("username"),
        raw=node,
    )


def parse_participant_action_results(
    iq_result: BinaryNode, action: WaGroupParticipantChangeAction
) -> list[WaParticipantActionResult]:
    """Parse the per-JID outcomes of a participant-change IQ result."""
    wrapper = find_node_child(iq_result, action)
    target = wrapper if wrapper is not None else iq_result
    results: list[WaParticipantActionResult] = []
    for child in get_node_children_by_tag(target, WA_NODE_TAGS["PARTICIPANT"]):
        parsed = parse_participant_action_result(child)
        if parsed is not None:
            results.append(parsed)
    return results


def parse_group_invite_info(node: BinaryNode) -> WaGroupInviteInfo:
    """Parse an invite preview from an IQ result (or ``<group>`` node)."""
    target = find_group_target(node)
    commons = parse_group_commons(target)
    participants: list[WaGroupInviteParticipantSample] = []
    for child in get_node_children_by_tag(target, WA_NODE_TAGS["PARTICIPANT"]):
        jid_attr = child.attrs.get("jid")
        if not jid_attr:
            continue
        participants.append(
            WaGroupInviteParticipantSample(
                jid=jid_attr,
                phone_number=child.attrs.get("phone_number"),
                type=child.attrs.get("type"),
            )
        )
    return WaGroupInviteInfo(
        jid=commons.jid,
        subject=commons.subject,
        size=commons.size,
        creation=commons.creation,
        subject_owner=commons.subject_owner,
        subject_owner_phone_number=commons.subject_owner_phone_number,
        subject_owner_username=commons.subject_owner_username,
        subject_time=commons.subject_time,
        addressing_mode=commons.addressing_mode,
        desc=commons.desc,
        desc_id=commons.desc_id,
        desc_owner=commons.desc_owner,
        desc_time=commons.desc_time,
        ephemeral=commons.ephemeral,
        ephemeral_trigger=commons.ephemeral_trigger,
        linked_parent_jid=commons.linked_parent_jid,
        membership_approval_enabled=commons.membership_approval_enabled,
        hidden_group=has_node_child(target, "hidden_group"),
        default_subgroup=has_node_child(target, "default_sub_group"),
        general_chat=has_node_child(target, "general_chat"),
        has_capi=has_node_child(target, "capi"),
        has_pending_membership_request=has_node_child(
            target, "membership_approval_request"
        ),
        participants=tuple(participants),
    )


def parse_membership_approval_requests(node: BinaryNode) -> list[WaMembershipRequest]:
    """Parse pending membership-approval requests from an IQ result."""
    container = find_node_child(node, "membership_approval_requests")
    if container is None:
        return []
    requests: list[WaMembershipRequest] = []
    for request_node in get_node_children_by_tag(
        container, "membership_approval_request"
    ):
        jid = request_node.attrs.get("jid")
        if not jid:
            continue
        request_time_raw = request_node.attrs.get("request_time")
        requests.append(
            WaMembershipRequest(
                jid=jid,
                requestor=request_node.attrs.get("requestor"),
                requestor_phone=request_node.attrs.get("requestor_pn"),
                requestor_username=request_node.attrs.get("requestor_username"),
                parent_group_jid=request_node.attrs.get("parent_group_jid"),
                request_time=int(request_time_raw) if request_time_raw else 0,
                request_method=request_node.attrs.get("request_method"),
            )
        )
    return requests


def _parse_sub_group_node(node: Any, default_subgroup: bool) -> WaCommunitySubGroup:
    """Parse one MEX sub-group node."""
    record = _try_as_record(node)
    subject = _try_as_record(record.get("subject") if record else None)
    properties = _try_as_record(record.get("properties") if record else None)
    approvals = _try_as_record(
        record.get("membership_approval_requests") if record else None
    )
    subject_time_raw = (
        _try_as_number(subject.get("creation_time")) if subject is not None else None
    )
    approvals_total_raw = _try_as_number(
        approvals.get("total_count") if approvals is not None else None
    )
    return WaCommunitySubGroup(
        jid=_try_as_string(record.get("id") if record else None) or "",
        subject=(_try_as_string(subject.get("value")) if subject is not None else None),
        subject_time=int(subject_time_raw) if subject_time_raw is not None else None,
        default_subgroup=default_subgroup,
        general_subgroup=(
            properties.get("general_chat") is True if properties else False
        ),
        hidden_subgroup=properties.get("hidden_group") is True if properties else False,
        membership_approval_enabled=(
            properties.get("membership_approval_mode_enabled") is True
            if properties
            else False
        ),
        pending_membership_requests=(
            int(approvals_total_raw) if approvals_total_raw is not None else 0
        ),
    )


def parse_group_is_internal_mex_response(data: Mapping[str, Any] | None) -> bool:
    """Whether the MEX group query flags the group as internal."""
    if data is None:
        return False
    query = _try_as_record(data.get("xwa2_group_query_by_id"))
    properties = _try_as_record(query.get("properties") if query else None)
    return properties is not None and properties.get("internal") is True


def parse_group_suspension_appeal_mex_response(
    data: Mapping[str, Any] | None,
) -> WaGroupSuspensionAppealResult:
    """Parse a group-suspension-appeal MEX response."""
    root = _try_as_record(
        data.get("wa_create_group_suspension_appeal") if data else None
    )
    response_code = _try_as_string(root.get("response_code")) if root else None
    return WaGroupSuspensionAppealResult(
        success=response_code in ("SUCCESS", "APPEAL_ALREADY_EXISTS"),
        response_code=response_code,
        error_message=_try_as_string(root.get("error_message")) if root else None,
        appeal_creation_time=(
            int(v)
            if (v := _try_as_number(root.get("appeal_creation_time")) if root else None)
            is not None
            else None
        ),
    )


def parse_sub_group_suggestions_mex_response(
    data: Mapping[str, Any] | None,
) -> list[WaCommunitySubGroupSuggestion]:
    """Parse sub-group suggestions from a MEX response."""
    query = _try_as_record(data.get("xwa2_group_query_by_id") if data else None)
    suggestions = _try_as_record(query.get("sub_group_suggestions") if query else None)
    edges = suggestions.get("edges") if suggestions else None
    results: list[WaCommunitySubGroupSuggestion] = []
    if not isinstance(edges, list):
        return results
    for edge in edges:
        edge_record = _try_as_record(edge)
        node = _try_as_record(edge_record.get("node")) if edge_record else None
        if node is None or not node.get("id"):
            continue
        subject = _try_as_record(node.get("subject"))
        description = _try_as_record(node.get("description"))
        creator = _try_as_record(node.get("creator"))
        results.append(
            WaCommunitySubGroupSuggestion(
                jid=str(node["id"]),
                subject=_try_as_string(subject.get("value")) if subject else None,
                description=(
                    _try_as_string(description.get("value")) if description else None
                ),
                creator=_try_as_string(creator.get("id")) if creator else None,
                creation_time=(
                    int(v)
                    if (v := _try_as_number(node.get("creation_time"))) is not None
                    else None
                ),
                participant_count=(
                    int(v)
                    if (v := _try_as_number(node.get("total_participants_count")))
                    is not None
                    else None
                ),
                is_existing_group=node.get("is_existing_group") is True,
                hidden_group=node.get("hidden_group") is True,
            )
        )
    return results


QueryWithContextFn = Callable[
    [str, BinaryNode, float | None, Mapping[str, Any] | None],
    Awaitable[BinaryNode],
]


class WaGroupCoordinator:
    """Group and community queries/mutations
    (created by :func:`create_group_coordinator`).

    Community sub-APIs (``fetch_sub_groups``, ``is_internal_group``,
    ``transfer_community_ownership``, ``fetch_subgroup_suggestions``,
    ``submit_group_suspension_appeal``) require an active MEX transport and
    raise when unavailable.
    """

    def __init__(
        self,
        query_with_context: QueryWithContextFn,
        mex_query: _MexQueryFn | None = None,
    ) -> None:
        self._query_with_context = query_with_context
        self._mex_query = mex_query

    def _require_mex(self, context: str) -> _MexQueryFn:
        if self._mex_query is None:
            raise ValueError(f"{context} requires a mex transport")
        return self._mex_query

    async def _change_participants(
        self,
        action: WaGroupParticipantChangeAction,
        group_jid: str,
        participants: list[str],
    ) -> list[WaParticipantActionResult]:
        context = f"group.{action}Participants"
        node = build_group_participant_change_iq(
            group_jid=group_jid, action=action, participants=participants
        )
        result = await self._query_with_context(context, node, None, None)
        assert_iq_result(result, context)
        return parse_participant_action_results(result, action)

    async def _query_invite(
        self, iq_type: str, group_jid: str, context: str
    ) -> tuple[BinaryNode, str]:
        node = build_iq_node(
            iq_type,
            group_jid,
            WA_XMLNS["GROUPS"],
            [BinaryNode(tag=WA_NODE_TAGS["INVITE"], attrs={})],
        )
        result = await self._query_with_context(context, node, None, None)
        assert_iq_result(result, context)
        invite_node = find_node_child(result, WA_NODE_TAGS["INVITE"])
        code = invite_node.attrs.get("code") if invite_node is not None else None
        if not code:
            raise ValueError(f"{context}: missing invite code in response")
        return result, code

    async def query_group_metadata(self, group_jid: str) -> WaGroupMetadata:
        """Fetch the full metadata for ``group_jid``."""
        node = build_iq_node(
            WA_IQ_TYPES["GET"],
            group_jid,
            WA_XMLNS["GROUPS"],
            [BinaryNode(tag=WA_NODE_TAGS["QUERY"], attrs={})],
        )
        result = await self._query_with_context("group.metadata", node, None, None)
        assert_iq_result(result, "group.metadata")
        return parse_group_metadata(result)

    async def query_all_groups(self) -> list[WaGroupMetadata]:
        """List every group the current account participates in."""
        result = await self._query_with_context(
            "group.list", build_list_participating_groups_iq(), None, None
        )
        assert_iq_result(result, "group.list")
        group_nodes = get_node_children_by_tag_from_children(
            result, WA_NODE_TAGS["GROUP"]
        )
        return [parse_group_metadata(node) for node in group_nodes]

    async def query_group_invite_info(self, code: str) -> WaGroupInviteInfo:
        """Preview the group behind invite ``code``."""
        node = build_iq_node(
            WA_IQ_TYPES["GET"],
            _defaults.GROUP_SERVER,
            WA_XMLNS["GROUPS"],
            [BinaryNode(tag=WA_NODE_TAGS["INVITE"], attrs={"code": code})],
        )
        result = await self._query_with_context("group.invite.info", node, None, None)
        assert_iq_result(result, "group.invite.info")
        return parse_group_invite_info(result)

    async def create_group(
        self,
        subject: str,
        participants: list[str],
        options: WaGroupCreateOptions | None = None,
    ) -> WaGroupMetadata:
        """Create a new group with ``subject`` and the given participant JIDs."""
        node = build_create_group_iq(
            BuildCreateGroupIqInput(
                subject=subject,
                participants=list(participants),
                description=options.description if options else None,
                linked_parent_jid=(options.linked_parent_jid if options else None),
            )
        )
        result = await self._query_with_context("group.create", node, None, None)
        assert_iq_result(result, "group.create")
        return parse_group_metadata(result)

    async def set_subject(self, group_jid: str, subject: str) -> None:
        """Rename the group."""
        node = build_iq_node(
            WA_IQ_TYPES["SET"],
            group_jid,
            WA_XMLNS["GROUPS"],
            [BinaryNode(tag=WA_NODE_TAGS["SUBJECT"], attrs={}, content=subject)],
        )
        result = await self._query_with_context("group.setSubject", node, None, None)
        assert_iq_result(result, "group.setSubject")

    async def set_description(
        self, group_jid: str, description: str | None, prev_desc_id: str | None = None
    ) -> None:
        """Set or clear (``None``) the group description."""
        desc_id = str(int(time.time() * 1000))
        attrs: dict[str, str] = {"id": desc_id}
        if prev_desc_id:
            attrs["prev"] = prev_desc_id
        content: bytes | str | list[BinaryNode] | None
        if description is None:
            attrs["delete"] = "true"
            content = None
        else:
            content = [
                BinaryNode(tag=WA_NODE_TAGS["BODY"], attrs={}, content=description)
            ]
        node = build_iq_node(
            WA_IQ_TYPES["SET"],
            group_jid,
            WA_XMLNS["GROUPS"],
            [BinaryNode(tag=WA_NODE_TAGS["DESCRIPTION"], attrs=attrs, content=content)],
        )
        result = await self._query_with_context(
            "group.setDescription", node, None, None
        )
        assert_iq_result(result, "group.setDescription")

    async def set_member_add_mode(
        self, group_jid: str, mode: WaGroupMemberAddMode
    ) -> None:
        """Set who can add members (``admin_add`` / ``all_member_add``)."""
        node = build_set_group_member_add_mode_iq(group_jid=group_jid, mode=mode)
        result = await self._query_with_context(
            "group.setMemberAddMode", node, None, {"groupJid": group_jid, "mode": mode}
        )
        assert_iq_result(result, "group.setMemberAddMode")

    async def set_member_link_mode(
        self, group_jid: str, mode: WaGroupMemberLinkMode
    ) -> None:
        """Set who can share the invite link (``admin_link`` / ``all_member_link``)."""
        node = build_set_group_member_link_mode_iq(group_jid=group_jid, mode=mode)
        result = await self._query_with_context(
            "group.setMemberLinkMode", node, None, {"groupJid": group_jid, "mode": mode}
        )
        assert_iq_result(result, "group.setMemberLinkMode")

    async def set_member_share_group_history_mode(
        self, group_jid: str, mode: WaGroupMemberShareGroupHistoryMode
    ) -> None:
        """Set whether new members see prior chat history."""
        node = build_set_group_member_share_group_history_mode_iq(
            group_jid=group_jid, mode=mode
        )
        result = await self._query_with_context(
            "group.setMemberShareGroupHistoryMode",
            node,
            None,
            {"groupJid": group_jid, "mode": mode},
        )
        assert_iq_result(result, "group.setMemberShareGroupHistoryMode")

    async def set_ephemeral_duration(
        self,
        group_jid: str,
        expiration_seconds: int | float,
        trigger: int | float | None = None,
    ) -> None:
        """Set the per-group disappearing-message lifetime in seconds."""
        if (
            not isinstance(expiration_seconds, (int, float))
            or isinstance(expiration_seconds, bool)
            or not math.isfinite(expiration_seconds)
            or int(expiration_seconds) != expiration_seconds
            or expiration_seconds < 0
        ):
            raise ValueError(
                "invalid expirationSeconds: "
                f"{_format_validation_value(expiration_seconds)}"
            )
        if trigger is not None and (
            not isinstance(trigger, (int, float))
            or isinstance(trigger, bool)
            or not math.isfinite(trigger)
            or int(trigger) != trigger
            or trigger < 0
        ):
            raise ValueError(f"invalid trigger: {_format_validation_value(trigger)}")
        node = build_set_group_ephemeral_iq(
            group_jid=group_jid,
            expiration_seconds=int(expiration_seconds),
            trigger=None if trigger is None else int(trigger),
        )
        context_data: dict[str, Any] = {
            "groupJid": group_jid,
            "expirationSeconds": expiration_seconds,
        }
        if trigger is not None:
            context_data["trigger"] = trigger
        result = await self._query_with_context(
            "group.setEphemeralDuration", node, None, context_data
        )
        assert_iq_result(result, "group.setEphemeralDuration")

    async def set_setting(
        self, group_jid: str, setting: WaGroupSetting, enabled: bool
    ) -> None:
        """Toggle a named group setting on or off."""
        tags = _SETTING_TAGS[setting]
        tag = tags["on"] if enabled else tags["off"]
        content: list[BinaryNode] | None = None
        if setting == "membership_approval_mode":
            content = [
                BinaryNode(
                    tag=WA_NODE_TAGS["GROUP_JOIN"],
                    attrs={"state": "on" if enabled else "off"},
                )
            ]
        node = build_iq_node(
            WA_IQ_TYPES["SET"],
            group_jid,
            WA_XMLNS["GROUPS"],
            [BinaryNode(tag=tag, attrs={}, content=content)],
        )
        result = await self._query_with_context("group.setSetting", node, None, None)
        assert_iq_result(result, "group.setSetting")

    async def add_participants(
        self, group_jid: str, participants: list[str]
    ) -> list[WaParticipantActionResult]:
        """Add participant JIDs; per-JID results carry the server status."""
        return await self._change_participants("add", group_jid, participants)

    async def remove_participants(
        self, group_jid: str, participants: list[str]
    ) -> list[WaParticipantActionResult]:
        """Remove participant JIDs; same per-JID result shape as add."""
        return await self._change_participants("remove", group_jid, participants)

    async def promote_participants(
        self, group_jid: str, participants: list[str]
    ) -> list[WaParticipantActionResult]:
        """Promote participants to admins."""
        return await self._change_participants("promote", group_jid, participants)

    async def demote_participants(
        self, group_jid: str, participants: list[str]
    ) -> list[WaParticipantActionResult]:
        """Demote admins back to regular participants."""
        return await self._change_participants("demote", group_jid, participants)

    async def leave_group(self, group_jids: list[str]) -> None:
        """Leave one or more groups (batched in a single IQ)."""
        node = build_leave_group_iq(list(group_jids))
        result = await self._query_with_context("group.leave", node, None, None)
        assert_iq_result(result, "group.leave")

    async def query_invite_code(self, group_jid: str) -> str:
        """Fetch the current invite code for ``group_jid``."""
        _, code = await self._query_invite(
            WA_IQ_TYPES["GET"], group_jid, "group.queryInviteCode"
        )
        return code

    async def revoke_invite(self, group_jid: str) -> WaRevokeInviteResult:
        """Rotate the invite link; returns the fresh code."""
        result, code = await self._query_invite(
            WA_IQ_TYPES["SET"], group_jid, "group.revokeInvite"
        )
        affected: list[WaParticipantActionResult] = []
        for child in get_node_children_by_tag(result, WA_NODE_TAGS["PARTICIPANT"]):
            parsed = parse_participant_action_result(child)
            if parsed is not None:
                affected.append(parsed)
        return WaRevokeInviteResult(code=code, affected_participants=tuple(affected))

    async def join_group_via_link(self, code: str) -> WaGroupJoinViaLinkResult:
        """Join a group via invite ``code`` (``pending`` when approval is needed)."""
        node = build_iq_node(
            WA_IQ_TYPES["SET"],
            _defaults.GROUP_SERVER,
            WA_XMLNS["GROUPS"],
            [BinaryNode(tag=WA_NODE_TAGS["INVITE"], attrs={"code": code})],
        )
        result = await self._query_with_context("group.joinViaLink", node, None, None)
        assert_iq_result(result, "group.joinViaLink")
        approval_node = find_node_child(result, "membership_approval_request")
        status: Literal["joined", "pending"] = "pending" if approval_node else "joined"
        target = (
            approval_node
            if approval_node is not None
            else find_node_child(result, WA_NODE_TAGS["GROUP"])
        )
        if target is None:
            raise ValueError(
                "expected <group> or <membership_approval_request> in join response"
            )
        group_jid = target.attrs.get("jid")
        if not group_jid:
            raise ValueError(f"{target.tag} in join response has no jid")
        return WaGroupJoinViaLinkResult(status=status, group_jid=group_jid)

    async def join_group_via_invite(self, code: str) -> WaGroupMetadata:
        """Join a group via invite ``code``; returns the joined metadata."""
        node = build_iq_node(
            WA_IQ_TYPES["SET"],
            _defaults.GROUP_SERVER,
            WA_XMLNS["GROUPS"],
            [BinaryNode(tag=WA_NODE_TAGS["INVITE"], attrs={"code": code})],
        )
        result = await self._query_with_context("group.joinViaInvite", node, None, None)
        assert_iq_result(result, "group.joinViaInvite")
        return parse_group_metadata(result)

    async def create_community(
        self, subject: str, options: WaCommunityCreateOptions | None = None
    ) -> WaGroupMetadata:
        """Create a community (parent group)."""
        if options is not None and options.membership_approval_mode == "open":
            parent: bool | dict[str, str] | None = True
        else:
            parent = {"default_membership_approval_mode": "request_required"}
        node = build_create_group_iq(
            BuildCreateGroupIqInput(
                subject=subject,
                participants=[],
                description=options.description if options else None,
                parent=parent,
                allow_non_admin_sub_group_creation=(
                    options.allow_non_admin_sub_group_creation if options else None
                )
                or False,
                create_general_chat=(options.create_general_chat if options else None)
                or False,
            )
        )
        result = await self._query_with_context("community.create", node, None, None)
        assert_iq_result(result, "community.create")
        return parse_group_metadata(result)

    async def deactivate_community(self, community_jid: str) -> None:
        """Deactivate (delete) a community."""
        node = build_deactivate_community_iq(community_jid)
        result = await self._query_with_context(
            "community.deactivate", node, None, None
        )
        assert_iq_result(result, "community.deactivate")

    async def link_sub_groups(
        self, community_jid: str, sub_group_jids: list[str]
    ) -> WaLinkSubGroupsResult:
        """Link existing groups as sub-groups of ``community_jid``."""
        node = build_link_sub_groups_iq(
            community_jid=community_jid,
            sub_groups=[SubGroupLink(jid=jid) for jid in sub_group_jids],
        )
        result = await self._query_with_context(
            "community.linkSubGroups", node, None, None
        )
        assert_iq_result(result, "community.linkSubGroups")
        links_node = find_node_child(result, "links")
        link_node = (
            find_node_child(links_node, "link") if links_node is not None else None
        )
        group_nodes = (
            get_node_children_by_tag(link_node, WA_NODE_TAGS["GROUP"])
            if link_node is not None
            else []
        )
        linked_jids: list[str] = []
        failed: list[WaCommunitySubGroupResult] = []
        for group_node in group_nodes:
            jid = group_node.attrs.get("jid")
            if not jid:
                continue
            error_node = find_node_child(group_node, WA_NODE_TAGS["ERROR"])
            error_attr = error_node.attrs.get("code") if error_node else None
            if error_attr is not None:
                failed.append(WaCommunitySubGroupResult(jid=jid, error=int(error_attr)))
            else:
                linked_jids.append(jid)
        return WaLinkSubGroupsResult(
            linked_jids=tuple(linked_jids), failed=tuple(failed)
        )

    async def unlink_sub_groups(
        self,
        community_jid: str,
        sub_group_jids: list[str],
        remove_orphaned_members: bool = False,
    ) -> WaUnlinkSubGroupsResult:
        """Unlink sub-groups from a community."""
        node = build_unlink_sub_groups_iq(
            BuildUnlinkSubGroupsIqInput(
                community_jid=community_jid,
                sub_group_jids=list(sub_group_jids),
                remove_orphaned_members=remove_orphaned_members,
            )
        )
        result = await self._query_with_context(
            "community.unlinkSubGroups", node, None, None
        )
        assert_iq_result(result, "community.unlinkSubGroups")
        unlink_node = find_node_child(result, "unlink")
        group_nodes = (
            get_node_children_by_tag(unlink_node, WA_NODE_TAGS["GROUP"])
            if unlink_node is not None
            else []
        )
        unlinked_jids: list[str] = []
        failed: list[WaCommunitySubGroupResult] = []
        for group_node in group_nodes:
            jid = group_node.attrs.get("jid")
            if not jid:
                continue
            error_node = find_node_child(group_node, WA_NODE_TAGS["ERROR"])
            error_attr = error_node.attrs.get("code") if error_node else None
            if error_attr is not None:
                failed.append(WaCommunitySubGroupResult(jid=jid, error=int(error_attr)))
            else:
                unlinked_jids.append(jid)
        return WaUnlinkSubGroupsResult(
            unlinked_jids=tuple(unlinked_jids), failed=tuple(failed)
        )

    async def query_linked_groups_participants(
        self, community_jid: str
    ) -> list[WaGroupParticipant]:
        """Return the merged participant list across a community's groups."""
        node = build_linked_groups_participants_iq(community_jid)
        result = await self._query_with_context(
            "community.linkedGroupsParticipants", node, None, None
        )
        assert_iq_result(result, "community.linkedGroupsParticipants")
        container = find_node_child(result, "linked_groups_participants")
        return parse_group_participants(container) if container is not None else []

    async def fetch_sub_groups(self, community_jid: str) -> WaCommunitySubGroupsResult:
        """List sub-groups (and announcement group) of a community via MEX."""
        mex_query = self._require_mex("community.fetchSubGroups")
        data = await mex_query(
            "FetchAllSubgroups",
            {
                "group_id": community_jid,
                "query_context": "INTERACTIVE",
                "sub_group_hint_id": None,
            },
        )
        query = _try_as_record(data.get("xwa2_group_query_by_id") if data else None)
        announcement_raw = query.get("default_sub_group") if query else None
        sub_groups_raw = _try_as_record(query.get("sub_groups")) if query else None
        edges = sub_groups_raw.get("edges") if sub_groups_raw else None
        sub_groups: list[WaCommunitySubGroup] = []
        if isinstance(edges, list):
            for edge in edges:
                edge_record = _try_as_record(edge)
                edge_node = edge_record.get("node") if edge_record else None
                if edge_node is None:
                    continue
                sub_groups.append(_parse_sub_group_node(edge_node, False))
        return WaCommunitySubGroupsResult(
            community_jid=community_jid,
            announcement_group=(
                _parse_sub_group_node(announcement_raw, True)
                if announcement_raw is not None
                else None
            ),
            sub_groups=tuple(sub_groups),
        )

    async def query_membership_approval_requests(
        self, group_jid: str
    ) -> list[WaMembershipRequest]:
        """List pending membership-approval requests for the group."""
        node = build_get_membership_approval_requests_iq(group_jid)
        result = await self._query_with_context(
            "group.membershipRequests", node, None, None
        )
        assert_iq_result(result, "group.membershipRequests")
        return parse_membership_approval_requests(result)

    async def approve_membership_requests(
        self, group_jid: str, participant_jids: list[str]
    ) -> None:
        """Approve the listed pending join requests."""
        node = build_membership_requests_action_iq(
            group_jid=group_jid, approve=list(participant_jids)
        )
        result = await self._query_with_context(
            "group.membershipRequests.approve", node, None, None
        )
        assert_iq_result(result, "group.membershipRequests.approve")

    async def reject_membership_requests(
        self, group_jid: str, participant_jids: list[str]
    ) -> None:
        """Reject the listed pending join requests."""
        node = build_membership_requests_action_iq(
            group_jid=group_jid, reject=list(participant_jids)
        )
        result = await self._query_with_context(
            "group.membershipRequests.reject", node, None, None
        )
        assert_iq_result(result, "group.membershipRequests.reject")

    async def cancel_membership_requests(
        self, group_jid: str, participant_jids: list[str]
    ) -> None:
        """Cancel the current account's own pending join requests."""
        node = build_cancel_membership_requests_iq(
            group_jid=group_jid, participant_jids=list(participant_jids)
        )
        result = await self._query_with_context(
            "group.membershipRequests.cancel", node, None, None
        )
        assert_iq_result(result, "group.membershipRequests.cancel")

    async def join_linked_group(
        self, community_jid: str, sub_group_jid: str, type: str | None = None
    ) -> None:
        """Join a linked sub-group of a community the account belongs to."""
        node = build_join_linked_group_iq(
            group_jid=community_jid, sub_group_jid=sub_group_jid, type=type
        )
        result = await self._query_with_context(
            "community.joinLinkedGroup", node, None, None
        )
        assert_iq_result(result, "community.joinLinkedGroup")

    async def is_internal_group(self, group_jid: str) -> bool:
        """Whether the group is flagged as an internal WhatsApp group."""
        mex_query = self._require_mex("group.isInternalGroup")
        data = await mex_query("FetchGroupIsInternal", {"id": group_jid})
        return parse_group_is_internal_mex_response(data)

    async def transfer_community_ownership(
        self, community_jid: str, new_owner_jid: str
    ) -> None:
        """Transfer community ownership (superadmin handoff)."""
        mex_query = self._require_mex("community.transferOwnership")
        await mex_query(
            "TransferCommunityOwnership",
            {
                "input": {
                    "group_id": community_jid,
                    "role_updates": [
                        {"new_role": "SUPERADMIN_MEMBER", "user_jid": new_owner_jid}
                    ],
                }
            },
        )

    async def fetch_subgroup_suggestions(
        self, community_jid: str, hint_subgroup_jid: str
    ) -> list[WaCommunitySubGroupSuggestion]:
        """List suggested sub-groups for a community, anchored on a hint group."""
        mex_query = self._require_mex("community.fetchSubgroupSuggestions")
        data = await mex_query(
            "FetchSubgroupSuggestions",
            {
                "group_id": community_jid,
                "query_context": "INTERACTIVE",
                "sub_group_hint_id": hint_subgroup_jid,
            },
        )
        return parse_sub_group_suggestions_mex_response(data)

    async def submit_group_suspension_appeal(
        self,
        group_jid: str,
        reason: str | None = None,
        debug_info: str = "{}",
    ) -> WaGroupSuspensionAppealResult:
        """Submit a suspension appeal for the group."""
        mex_query = self._require_mex("group.submitSuspensionAppeal")
        parsed = parse_jid_full(group_jid)
        data = await mex_query(
            "GroupSuspensionAppeal",
            {
                "input": {
                    "group_jid": parsed.user,
                    "appeal_reason": reason,
                    "debug_info": debug_info,
                }
            },
        )
        return parse_group_suspension_appeal_mex_response(data)


def create_group_coordinator(
    query_with_context: QueryWithContextFn,
    mex_query: _MexQueryFn | None = None,
) -> WaGroupCoordinator:
    """Create a :class:`WaGroupCoordinator` from an IQ query function."""
    return WaGroupCoordinator(
        query_with_context=query_with_context, mex_query=mex_query
    )
