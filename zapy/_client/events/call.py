"""Call stanza parser (``src/client/events/call.ts``)."""

from __future__ import annotations

from dataclasses import dataclass, field

from zapy._transport.node.helpers import (
    find_node_child,
    get_first_node_child,
    get_node_children,
    has_node_child,
)
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int

# Mirrors ``WA_CALL_PAYLOAD_TAGS`` in ``src/protocol/call.ts``.
_CALL_PAYLOAD_TAGS = frozenset(
    {
        "offer",
        "offer_notice",
        "accept",
        "preaccept",
        "reject",
        "terminate",
        "transport",
        "mute",
        "video_state",
        "group_info",
        "group_update",
        "enc_rekey",
        "peer_state",
        "flow_control",
        "web_client",
    }
)

# Payload tags that wa-web answers with a typed ``<receipt>`` child instead of
# a plain ``<ack class="call"/>``. Source: ``WAWebHandleVoipCall.js``.
CALL_RECEIPT_PAYLOAD_TAGS = frozenset({"offer", "accept", "reject", "enc_rekey"})

# Mirrors ``WA_CALL_NODE_ATTRS`` / ``WA_CALL_CHILD_TAGS`` in ``src/protocol/call.ts``.
_CALL_ID = "call-id"
_CALL_CREATOR = "call-creator"
_GROUP_JID = "group-jid"
_CALLER_PN = "caller_pn"
_CALLER_COUNTRY_CODE = "caller_country_code"
_USERNAME = "username"
_NOTIFY = "notify"
_SENDER_LID = "sender_lid"
_PLATFORM = "platform"
_VERSION = "version"
_REASON = "reason"
_USER_PN = "user_pn"
_GUEST_NAME = "guest_name"
_VIDEO = "video"
_SILENCE = "silence"
_GROUP_INFO = "group_info"


@dataclass(frozen=True, slots=True)
class WaCallGroupParticipant:
    """One participant snapshot inside a call ``<group_info>`` block."""

    jid: str
    user_pn_jid: str | None = None
    username: str | None = None
    guest_name: str | None = None


@dataclass(frozen=True, slots=True)
class ParsedCall:
    """A ``<call>`` stanza: typed payload discriminator plus caller metadata."""

    type: str
    is_video: bool = False
    payload_tag: str | None = None
    call_id: str | None = None
    call_creator_jid: str | None = None
    sender_lid_jid: str | None = None
    caller_pn_jid: str | None = None
    group_jid: str | None = None
    caller_username: str | None = None
    caller_country_code: str | None = None
    caller_push_name: str | None = None
    peer_platform: str | None = None
    peer_app_version: str | None = None
    timestamp_seconds: int | None = None
    end_timestamp_seconds: int | None = None
    silence_reason: str | None = None
    group_info: list[WaCallGroupParticipant] | None = field(default=None)


def _parse_group_info(node: BinaryNode) -> list[WaCallGroupParticipant] | None:
    children = get_node_children(node)
    if not children:
        return None
    out: list[WaCallGroupParticipant] = []
    for child in children:
        jid = child.attrs.get("jid")
        if not jid:
            continue
        out.append(
            WaCallGroupParticipant(
                jid=jid,
                user_pn_jid=child.attrs.get(_USER_PN),
                username=child.attrs.get(_USERNAME),
                guest_name=child.attrs.get(_GUEST_NAME),
            )
        )
    return out if out else None


def parse_call_node(node: BinaryNode) -> ParsedCall:
    """Parse a ``<call>`` stanza into its typed payload plus caller metadata."""
    payload = get_first_node_child(node)
    if payload is None:
        return ParsedCall(type="unknown", is_video=False)
    payload_tag = payload.tag
    call_type = payload_tag if payload_tag in _CALL_PAYLOAD_TAGS else "unknown"
    group_info_node = find_node_child(payload, _GROUP_INFO)
    silence_node = find_node_child(payload, _SILENCE)
    return ParsedCall(
        type=call_type,
        payload_tag=payload_tag,
        call_id=payload.attrs.get(_CALL_ID),
        call_creator_jid=payload.attrs.get(_CALL_CREATOR),
        sender_lid_jid=node.attrs.get(_SENDER_LID),
        caller_pn_jid=payload.attrs.get(_CALLER_PN),
        group_jid=payload.attrs.get(_GROUP_JID),
        is_video=has_node_child(payload, _VIDEO),
        caller_username=payload.attrs.get(_USERNAME),
        caller_country_code=payload.attrs.get(_CALLER_COUNTRY_CODE),
        caller_push_name=payload.attrs.get(_NOTIFY),
        peer_platform=node.attrs.get(_PLATFORM),
        peer_app_version=node.attrs.get(_VERSION),
        timestamp_seconds=parse_optional_int(node.attrs.get("t")),
        end_timestamp_seconds=parse_optional_int(node.attrs.get("e")),
        silence_reason=silence_node.attrs.get(_REASON)
        if silence_node is not None
        else None,
        group_info=_parse_group_info(group_info_node)
        if group_info_node is not None
        else None,
    )
