"""Group notification parser (``src/client/events/group.ts``)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._protocol.notification import WA_NOTIFICATION_TYPES
from zapy._transport.node.helpers import (
    find_node_child,
    get_node_children,
    get_node_children_by_tag,
    get_node_text_content,
)
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int

if TYPE_CHECKING:
    from zapy._client.events.incoming import WaIncomingUnhandledStanzaEvent

# Mirrors ``WA_GROUP_NOTIFICATION_TAGS`` in ``src/protocol/notification.ts``.
# The shared protocol table lands with the protocol layer; values are copied
# verbatim so event parsing stays wire-identical meanwhile.
_GROUP_TAGS = {
    "CREATE": "create",
    "ADD": "add",
    "DELETE": "delete",
    "REMOVE": "remove",
    "PROMOTE": "promote",
    "DEMOTE": "demote",
    "LINKED_GROUP_PROMOTE": "linked_group_promote",
    "LINKED_GROUP_DEMOTE": "linked_group_demote",
    "MODIFY": "modify",
    "SUBJECT": "subject",
    "DESCRIPTION": "description",
    "LOCKED": "locked",
    "UNLOCKED": "unlocked",
    "ANNOUNCEMENT": "announcement",
    "NOT_ANNOUNCEMENT": "not_announcement",
    "NO_FREQUENTLY_FORWARDED": "no_frequently_forwarded",
    "FREQUENTLY_FORWARDED_OK": "frequently_forwarded_ok",
    "INVITE": "invite",
    "EPHEMERAL": "ephemeral",
    "NOT_EPHEMERAL": "not_ephemeral",
    "REVOKE": "revoke",
    "SUSPENDED": "suspended",
    "UNSUSPENDED": "unsuspended",
    "GROWTH_LOCKED": "growth_locked",
    "GROWTH_UNLOCKED": "growth_unlocked",
    "LINK": "link",
    "UNLINK": "unlink",
    "MEMBERSHIP_APPROVAL_MODE": "membership_approval_mode",
    "MEMBERSHIP_APPROVAL_REQUEST": "membership_approval_request",
    "CREATED_MEMBERSHIP_REQUESTS": "created_membership_requests",
    "REVOKED_MEMBERSHIP_REQUESTS": "revoked_membership_requests",
    "ALLOW_NON_ADMIN_SUB_GROUP_CREATION": "allow_non_admin_sub_group_creation",
    "NOT_ALLOW_NON_ADMIN_SUB_GROUP_CREATION": "not_allow_non_admin_sub_group_creation",
    "ALLOW_ADMIN_REPORTS": "allow_admin_reports",
    "NOT_ALLOW_ADMIN_REPORTS": "not_allow_admin_reports",
    "REPORTS": "reports",
    "CREATED_SUB_GROUP_SUGGESTION": "created_sub_group_suggestion",
    "REVOKED_SUB_GROUP_SUGGESTIONS": "revoked_sub_group_suggestions",
    "CHANGE_NUMBER": "change_number",
    "MEMBER_ADD_MODE": "member_add_mode",
    "AUTO_ADD_DISABLED": "auto_add_disabled",
    "IS_CAPI_HOSTED_GROUP": "is_capi_hosted_group",
    "GROUP_SAFETY_CHECK": "group_safety_check",
    "LIMIT_SHARING_ENABLED": "limit_sharing_enabled",
    "MISSING_PARTICIPANT_IDENTIFICATION": "missing_participant_identification",
}


@dataclass(frozen=True, slots=True)
class WaGroupEventParticipant:
    """One group participant as carried in the stanza (LID or PN addressing)."""

    jid: str | None = None
    role: str | None = None
    lid_jid: str | None = None
    phone_jid: str | None = None
    display_name: str | None = None
    username: str | None = None
    expiration_seconds: int | None = None


@dataclass(frozen=True, slots=True)
class WaGroupEventLinkedGroup:
    """One linked community subgroup."""

    jid: str | None = None
    subject: str | None = None
    subject_timestamp_seconds: int | None = None
    hidden_subgroup: bool | None = None


@dataclass(frozen=True, slots=True)
class WaGroupEventMembershipRequest:
    """One membership request entry."""

    jid: str | None = None
    username: str | None = None
    phone_jid: str | None = None


@dataclass(frozen=True, slots=True)
class WaGroupEventSubgroupSuggestion:
    """One suggested (or existing) subgroup."""

    group_jid: str | None = None
    owner_jid: str | None = None
    subject: str | None = None
    description: str | None = None
    timestamp_seconds: int | None = None
    is_existing_group: bool | None = None
    participant_count: int | None = None
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class WaGroupEvent:
    """A typed group notification action plus the raw stanza and action nodes."""

    raw_node: BinaryNode
    raw_action_node: BinaryNode
    stanza_id: str | None
    chat_jid: str | None
    stanza_type: str | None
    offline: bool
    group_jid: str | None
    author_jid: str | None
    timestamp_seconds: int | None
    action: str
    participants: list[WaGroupEventParticipant] | None = None
    linked_groups: list[WaGroupEventLinkedGroup] | None = None
    membership_requests: list[WaGroupEventMembershipRequest] | None = None
    subgroup_suggestions: list[WaGroupEventSubgroupSuggestion] | None = None
    context_group_jid: str | None = None
    request_method: str | None = None
    subject: str | None = None
    subject_owner_jid: str | None = None
    description: str | None = None
    description_id: str | None = None
    code: str | None = None
    expiration_seconds: int | None = None
    mode: str | None = None
    enabled: bool | None = None
    reason: str | None = None
    details: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class WaParseGroupNotificationResult:
    """Outcome of ``parse_group_notification_events``."""

    events: list[WaGroupEvent]
    unhandled: list[WaIncomingUnhandledStanzaEvent]


def parse_participants(node: BinaryNode) -> list[WaGroupEventParticipant]:
    """Parse the ``<participant>`` children of an action node."""
    participants: list[WaGroupEventParticipant] = []
    for participant_node in get_node_children_by_tag(node, WA_NODE_TAGS["PARTICIPANT"]):
        participants.append(
            WaGroupEventParticipant(
                jid=participant_node.attrs.get("jid"),
                role=participant_node.attrs.get("type"),
                lid_jid=participant_node.attrs.get("lid"),
                phone_jid=participant_node.attrs.get("phone_number"),
                display_name=participant_node.attrs.get("display_name"),
                username=participant_node.attrs.get("username"),
                expiration_seconds=parse_optional_int(
                    participant_node.attrs.get("expiration")
                ),
            )
        )
    return participants


def _parse_linked_groups(node: BinaryNode) -> list[WaGroupEventLinkedGroup]:
    groups: list[WaGroupEventLinkedGroup] = []
    for group_node in get_node_children_by_tag(node, WA_NODE_TAGS["GROUP"]):
        groups.append(
            WaGroupEventLinkedGroup(
                jid=group_node.attrs.get("jid"),
                subject=group_node.attrs.get("subject"),
                subject_timestamp_seconds=parse_optional_int(
                    group_node.attrs.get("s_t")
                ),
                hidden_subgroup=find_node_child(group_node, "hidden_group") is not None,
            )
        )
    return groups


def _parse_membership_requests(node: BinaryNode) -> list[WaGroupEventMembershipRequest]:
    requests: list[WaGroupEventMembershipRequest] = []
    for request_node in get_node_children_by_tag(node, "requested_user"):
        requests.append(
            WaGroupEventMembershipRequest(
                jid=request_node.attrs.get("jid"),
                username=request_node.attrs.get("username"),
                phone_jid=request_node.attrs.get("phone_number"),
            )
        )
    return requests


def _first_attr_jid(node: BinaryNode, tags: tuple[str, ...]) -> str | None:
    for tag in tags:
        child = find_node_child(node, tag)
        if child is not None:
            jid = child.attrs.get("jid")
            if jid:
                return jid
    return None


def _parse_text_flag(node: BinaryNode | None) -> bool | None:
    if node is None:
        return None
    text = get_node_text_content(node)
    if text is None:
        return None
    return text == "true"


def _parse_subgroup_suggestion(node: BinaryNode) -> WaGroupEventSubgroupSuggestion:
    subject_node = find_node_child(node, WA_NODE_TAGS["SUBJECT"])
    description_node = find_node_child(node, WA_NODE_TAGS["DESCRIPTION"])
    description_body_node = (
        find_node_child(description_node, WA_NODE_TAGS["BODY"])
        if description_node is not None
        else None
    )
    participant_count_node = find_node_child(node, "participant_count")
    return WaGroupEventSubgroupSuggestion(
        group_jid=node.attrs.get("jid"),
        owner_jid=node.attrs.get("creator"),
        subject=get_node_text_content(subject_node),
        description=get_node_text_content(description_body_node),
        timestamp_seconds=parse_optional_int(node.attrs.get("creation")),
        is_existing_group=_parse_text_flag(find_node_child(node, "is_existing_group")),
        participant_count=parse_optional_int(
            get_node_text_content(participant_count_node)
            if participant_count_node is not None
            else None
        ),
        reason=node.attrs.get("reason"),
    )


def _parse_subgroup_suggestions(
    node: BinaryNode,
) -> list[WaGroupEventSubgroupSuggestion]:
    suggestions: list[WaGroupEventSubgroupSuggestion] = []
    for suggestion_node in get_node_children_by_tag(node, "sub_group_suggestion"):
        suggestions.append(_parse_subgroup_suggestion(suggestion_node))
    return suggestions


def _base_fields(
    notification_node: BinaryNode, action_node: BinaryNode
) -> dict[str, Any]:
    # Local mirror of ``createIncomingBaseEvent`` plus the group-specific
    # aliases; kept here (instead of importing ``incoming``) because
    # ``incoming`` imports this module.
    base: dict[str, Any] = {
        "raw_node": notification_node,
        "raw_action_node": action_node,
        "stanza_id": notification_node.attrs.get("id"),
        "chat_jid": notification_node.attrs.get("from"),
        "stanza_type": notification_node.attrs.get("type"),
        "offline": "offline" in notification_node.attrs,
        "group_jid": notification_node.attrs.get("from"),
        "author_jid": notification_node.attrs.get("participant"),
        "timestamp_seconds": parse_optional_int(notification_node.attrs.get("t")),
    }
    return base


def _parse_create_group_action(
    notification_node: BinaryNode, action_node: BinaryNode
) -> WaGroupEvent:
    group_node = find_node_child(action_node, WA_NODE_TAGS["GROUP"])
    if group_node is None:
        raise ValueError("create action missing group child")
    description_node = find_node_child(group_node, WA_NODE_TAGS["DESCRIPTION"])
    description_body_node = (
        find_node_child(description_node, WA_NODE_TAGS["BODY"])
        if description_node is not None
        else None
    )
    membership_approval_mode_node = find_node_child(
        group_node, WA_NODE_TAGS["MEMBERSHIP_APPROVAL_MODE"]
    )
    group_join_node = (
        find_node_child(membership_approval_mode_node, WA_NODE_TAGS["GROUP_JOIN"])
        if membership_approval_mode_node is not None
        else None
    )
    ephemeral_node = find_node_child(group_node, WA_NODE_TAGS["EPHEMERAL"])
    base = _base_fields(notification_node, action_node)
    return WaGroupEvent(
        action="create",
        participants=parse_participants(group_node),
        subject=group_node.attrs.get("subject"),
        subject_owner_jid=group_node.attrs.get("s_o"),
        description=get_node_text_content(description_body_node),
        description_id=description_node.attrs.get("id")
        if description_node is not None
        else None,
        reason=action_node.attrs.get("reason"),
        context_group_jid=action_node.attrs.get("context_group_jid"),
        details={
            "creator_jid": group_node.attrs.get("creator"),
            "creator_phone_jid": group_node.attrs.get("creator_pn"),
            "creator_username": group_node.attrs.get("creator_username"),
            "creator_country_code": group_node.attrs.get("creator_country_code"),
            "creation_seconds": parse_optional_int(group_node.attrs.get("creation")),
            "announce_enabled": find_node_child(
                group_node, WA_NODE_TAGS["ANNOUNCEMENT"]
            )
            is not None,
            "restrict_enabled": find_node_child(group_node, WA_NODE_TAGS["LOCKED"])
            is not None,
            "no_frequently_forwarded_enabled": find_node_child(
                group_node, _GROUP_TAGS["NO_FREQUENTLY_FORWARDED"]
            )
            is not None,
            "support_enabled": find_node_child(group_node, "support") is not None,
            "is_parent_group": find_node_child(group_node, "parent") is not None,
            "default_subgroup": find_node_child(group_node, "default_sub_group")
            is not None,
            "general_subgroup": find_node_child(group_node, "general_chat") is not None,
            "hidden_subgroup": find_node_child(group_node, "hidden_group") is not None,
            "group_safety_check": find_node_child(
                group_node, _GROUP_TAGS["GROUP_SAFETY_CHECK"]
            )
            is not None,
            "has_capi": find_node_child(group_node, "capi") is not None,
            "limit_sharing_enabled": find_node_child(
                group_node, _GROUP_TAGS["LIMIT_SHARING_ENABLED"]
            )
            is not None,
            "size": parse_optional_int(group_node.attrs.get("size")),
            "ephemeral_duration": parse_optional_int(
                ephemeral_node.attrs.get("expiration")
                if ephemeral_node is not None
                else None
            ),
            "disappearing_trigger": ephemeral_node.attrs.get("trigger")
            if ephemeral_node is not None
            else None,
            "membership_approval_enabled": group_join_node is not None
            and group_join_node.attrs.get("state") == "on",
            "allow_non_admin_sub_group_creation": find_node_child(
                group_node, _GROUP_TAGS["ALLOW_NON_ADMIN_SUB_GROUP_CREATION"]
            )
            is not None,
            "linked_parent_group_jid": _first_attr_jid(
                group_node, ("linked_parent", "parent")
            ),
        },
        **base,
    )


def _parse_group_action_node(
    notification_node: BinaryNode, action_node: BinaryNode
) -> WaGroupEvent | None:
    base = _base_fields(notification_node, action_node)
    tag = action_node.tag
    if tag == _GROUP_TAGS["CREATE"]:
        return _parse_create_group_action(notification_node, action_node)
    if tag == _GROUP_TAGS["ADD"]:
        return WaGroupEvent(
            action="add",
            participants=parse_participants(action_node),
            reason=action_node.attrs.get("reason"),
            **base,
        )
    if tag == _GROUP_TAGS["DELETE"]:
        return WaGroupEvent(
            action="delete", reason=action_node.attrs.get("reason"), **base
        )
    if tag == _GROUP_TAGS["REMOVE"]:
        return WaGroupEvent(
            action="remove",
            participants=parse_participants(action_node),
            reason=action_node.attrs.get("reason"),
            **base,
        )
    if tag == _GROUP_TAGS["PROMOTE"]:
        return WaGroupEvent(
            action="promote", participants=parse_participants(action_node), **base
        )
    if tag == _GROUP_TAGS["DEMOTE"]:
        return WaGroupEvent(
            action="demote", participants=parse_participants(action_node), **base
        )
    if tag == _GROUP_TAGS["LINKED_GROUP_PROMOTE"]:
        return WaGroupEvent(
            action="linked_group_promote",
            participants=parse_participants(action_node),
            context_group_jid=action_node.attrs.get("jid"),
            **base,
        )
    if tag == _GROUP_TAGS["LINKED_GROUP_DEMOTE"]:
        return WaGroupEvent(
            action="linked_group_demote",
            participants=parse_participants(action_node),
            context_group_jid=action_node.attrs.get("jid"),
            **base,
        )
    if tag == _GROUP_TAGS["MODIFY"]:
        return WaGroupEvent(
            action="modify", participants=parse_participants(action_node), **base
        )
    if tag == _GROUP_TAGS["SUBJECT"]:
        return WaGroupEvent(
            action="subject",
            subject=action_node.attrs.get("subject"),
            subject_owner_jid=action_node.attrs.get("s_o"),
            details={
                "subject_owner_phone_jid": action_node.attrs.get("s_o_pn"),
                "subject_owner_username": action_node.attrs.get("s_o_username"),
                "subject_timestamp_seconds": parse_optional_int(
                    action_node.attrs.get("s_t")
                ),
            },
            **base,
        )
    if tag == _GROUP_TAGS["DESCRIPTION"]:
        has_delete_child = (
            find_node_child(action_node, _GROUP_TAGS["DELETE"]) is not None
        )
        body_node = find_node_child(action_node, WA_NODE_TAGS["BODY"])
        return WaGroupEvent(
            action="description",
            description=None if has_delete_child else get_node_text_content(body_node),
            description_id=action_node.attrs.get("id"),
            enabled=not has_delete_child,
            **base,
        )
    if tag == _GROUP_TAGS["LOCKED"]:
        return WaGroupEvent(
            action="restrict",
            enabled=True,
            mode=action_node.attrs.get("threshold"),
            **base,
        )
    if tag == _GROUP_TAGS["UNLOCKED"]:
        return WaGroupEvent(action="restrict", enabled=False, **base)
    if tag == _GROUP_TAGS["ANNOUNCEMENT"]:
        return WaGroupEvent(action="announce", enabled=True, **base)
    if tag == _GROUP_TAGS["NOT_ANNOUNCEMENT"]:
        return WaGroupEvent(action="announce", enabled=False, **base)
    if tag == _GROUP_TAGS["NO_FREQUENTLY_FORWARDED"]:
        return WaGroupEvent(action="no_frequently_forwarded", enabled=True, **base)
    if tag == _GROUP_TAGS["FREQUENTLY_FORWARDED_OK"]:
        return WaGroupEvent(action="no_frequently_forwarded", enabled=False, **base)
    if tag == _GROUP_TAGS["INVITE"]:
        return WaGroupEvent(action="invite", code=action_node.attrs.get("code"), **base)
    if tag == _GROUP_TAGS["EPHEMERAL"]:
        return WaGroupEvent(
            action="ephemeral",
            expiration_seconds=parse_optional_int(action_node.attrs.get("expiration")),
            mode=action_node.attrs.get("trigger"),
            **base,
        )
    if tag == _GROUP_TAGS["NOT_EPHEMERAL"]:
        return WaGroupEvent(action="ephemeral", expiration_seconds=0, **base)
    if tag == _GROUP_TAGS["REVOKE"]:
        return WaGroupEvent(
            action="revoke_invite", participants=parse_participants(action_node), **base
        )
    if tag == _GROUP_TAGS["SUSPENDED"]:
        return WaGroupEvent(action="suspend", enabled=True, **base)
    if tag == _GROUP_TAGS["UNSUSPENDED"]:
        return WaGroupEvent(action="suspend", enabled=False, **base)
    if tag == _GROUP_TAGS["GROWTH_LOCKED"]:
        return WaGroupEvent(
            action="growth_locked",
            expiration_seconds=parse_optional_int(action_node.attrs.get("expiration")),
            mode=action_node.attrs.get("type"),
            **base,
        )
    if tag == _GROUP_TAGS["GROWTH_UNLOCKED"]:
        return WaGroupEvent(action="growth_unlocked", **base)
    if tag == _GROUP_TAGS["LINK"]:
        return WaGroupEvent(
            action="link",
            mode=action_node.attrs.get("link_type"),
            linked_groups=_parse_linked_groups(action_node),
            **base,
        )
    if tag == _GROUP_TAGS["UNLINK"]:
        return WaGroupEvent(
            action="unlink",
            mode=action_node.attrs.get("unlink_type"),
            reason=action_node.attrs.get("unlink_reason"),
            linked_groups=_parse_linked_groups(action_node),
            **base,
        )
    if tag == _GROUP_TAGS["MEMBERSHIP_APPROVAL_MODE"]:
        group_join_node = find_node_child(action_node, WA_NODE_TAGS["GROUP_JOIN"])
        return WaGroupEvent(
            action="membership_approval_mode",
            enabled=group_join_node is not None
            and group_join_node.attrs.get("state") == "on",
            details={"triggered": action_node.attrs.get("triggered")},
            **base,
        )
    if tag == _GROUP_TAGS["MEMBERSHIP_APPROVAL_REQUEST"]:
        return WaGroupEvent(
            action="membership_approval_request",
            request_method=action_node.attrs.get("request_method"),
            context_group_jid=action_node.attrs.get("parent_group_jid"),
            **base,
        )
    if tag == _GROUP_TAGS["CREATED_MEMBERSHIP_REQUESTS"]:
        return WaGroupEvent(
            action="created_membership_requests",
            request_method=action_node.attrs.get("request_method"),
            context_group_jid=action_node.attrs.get("parent_group_jid"),
            membership_requests=_parse_membership_requests(action_node),
            details={
                "suppress_system_message": action_node.attrs.get("suppress_sys_msg")
                == "true"
            },
            **base,
        )
    if tag == _GROUP_TAGS["REVOKED_MEMBERSHIP_REQUESTS"]:
        return WaGroupEvent(
            action="revoked_membership_requests",
            participants=parse_participants(action_node),
            **base,
        )
    if tag == _GROUP_TAGS["ALLOW_NON_ADMIN_SUB_GROUP_CREATION"]:
        return WaGroupEvent(
            action="allow_non_admin_sub_group_creation", enabled=True, **base
        )
    if tag == _GROUP_TAGS["NOT_ALLOW_NON_ADMIN_SUB_GROUP_CREATION"]:
        return WaGroupEvent(
            action="allow_non_admin_sub_group_creation", enabled=False, **base
        )
    if tag == _GROUP_TAGS["ALLOW_ADMIN_REPORTS"]:
        return WaGroupEvent(
            action="allow_admin_reports",
            enabled=True,
            details={"triggered": action_node.attrs.get("triggered")},
            **base,
        )
    if tag == _GROUP_TAGS["NOT_ALLOW_ADMIN_REPORTS"]:
        return WaGroupEvent(
            action="allow_admin_reports",
            enabled=False,
            details={"triggered": action_node.attrs.get("triggered")},
            **base,
        )
    if tag == _GROUP_TAGS["REPORTS"]:
        return WaGroupEvent(action="admin_reports", **base)
    if tag == _GROUP_TAGS["CREATED_SUB_GROUP_SUGGESTION"]:
        return WaGroupEvent(
            action="created_sub_group_suggestion",
            subgroup_suggestions=_parse_subgroup_suggestions(action_node),
            **base,
        )
    if tag == _GROUP_TAGS["REVOKED_SUB_GROUP_SUGGESTIONS"]:
        return WaGroupEvent(
            action="revoked_sub_group_suggestions",
            subgroup_suggestions=_parse_subgroup_suggestions(action_node),
            **base,
        )
    if tag == _GROUP_TAGS["CHANGE_NUMBER"]:
        return WaGroupEvent(
            action="change_number",
            subgroup_suggestions=_parse_subgroup_suggestions(action_node),
            details={
                "old_owner_jid": notification_node.attrs.get("participant"),
                "new_owner_jid": action_node.attrs.get("jid"),
            },
            **base,
        )
    if tag == _GROUP_TAGS["MEMBER_ADD_MODE"]:
        return WaGroupEvent(
            action="member_add_mode", mode=get_node_text_content(action_node), **base
        )
    if tag == _GROUP_TAGS["AUTO_ADD_DISABLED"]:
        return WaGroupEvent(action="auto_add_disabled", enabled=True, **base)
    if tag == _GROUP_TAGS["IS_CAPI_HOSTED_GROUP"]:
        return WaGroupEvent(action="is_capi_hosted_group", enabled=True, **base)
    if tag == _GROUP_TAGS["GROUP_SAFETY_CHECK"]:
        return WaGroupEvent(action="group_safety_check", enabled=True, **base)
    if tag == _GROUP_TAGS["LIMIT_SHARING_ENABLED"]:
        return WaGroupEvent(action="limit_sharing_enabled", enabled=True, **base)
    if tag == _GROUP_TAGS["MISSING_PARTICIPANT_IDENTIFICATION"]:
        return WaGroupEvent(action="missing_participant_identification", **base)
    return None


def _unhandled_reason(
    notification_node: BinaryNode, action_tag: str, suffix: str
) -> str:
    stanza_type = notification_node.attrs.get("type") or "undefined"
    return f"notification.{stanza_type}.{action_tag}.{suffix}"


def parse_group_notification_events(
    notification_node: BinaryNode,
) -> WaParseGroupNotificationResult:
    """Parse a ``w:gp2`` group notification into typed events plus unhandled stanzas."""
    from zapy._client.events.incoming import WaIncomingUnhandledStanzaEvent

    if (
        notification_node.tag != WA_NODE_TAGS["NOTIFICATION"]
        or notification_node.attrs.get("type") != WA_NOTIFICATION_TYPES["GROUP"]
    ):
        return WaParseGroupNotificationResult(events=[], unhandled=[])

    events: list[WaGroupEvent] = []
    unhandled: list[WaIncomingUnhandledStanzaEvent] = []
    for action_node in get_node_children(notification_node):
        try:
            parsed_event = _parse_group_action_node(notification_node, action_node)
            if parsed_event is None:
                unhandled.append(
                    WaIncomingUnhandledStanzaEvent(
                        raw_node=notification_node,
                        stanza_id=notification_node.attrs.get("id"),
                        chat_jid=notification_node.attrs.get("from"),
                        stanza_type=notification_node.attrs.get("type"),
                        offline="offline" in notification_node.attrs,
                        reason=_unhandled_reason(
                            notification_node, action_node.tag, "not_supported"
                        ),
                    )
                )
                continue
            events.append(parsed_event)
        except Exception:
            unhandled.append(
                WaIncomingUnhandledStanzaEvent(
                    raw_node=notification_node,
                    stanza_id=notification_node.attrs.get("id"),
                    chat_jid=notification_node.attrs.get("from"),
                    stanza_type=notification_node.attrs.get("type"),
                    offline="offline" in notification_node.attrs,
                    reason=_unhandled_reason(
                        notification_node, action_node.tag, "parse_failed"
                    ),
                )
            )
    return WaParseGroupNotificationResult(events=events, unhandled=unhandled)
