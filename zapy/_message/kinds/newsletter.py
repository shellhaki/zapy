"""Newsletter live-update handling (mirrors ``src/message/kinds/newsletter.ts``).

Messages and updates are plain ``dict`` trees (``MessageDict``). Event shapes
mirror ``src/client/types.ts`` (``WaIncoming*`` newsletter events); they
travel with the client layer (``zapy._client``) when it lands.

TEMPORARY (sibling layers not yet ported): ``WA_EDIT_ATTRS`` is a verbatim
copy of ``src/protocol/message.ts`` (see also
``zapy._message.encode.content``). It moves to ``zapy._protocol.message``
once that lands.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from zapy._infra.log import Logger
from zapy._message.context_info import (
    pick_incoming_expiration_seconds,
    proto_message_to_dict,
)
from zapy._message.encode.content import MessageDict
from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._proto import WAProto_pb2
from zapy._transport.node.helpers import (
    decode_node_content_base64_or_bytes,
    find_node_child,
)
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int, to_error

# Verbatim ``src/protocol/message.ts``.
WA_EDIT_ATTRS: dict[str, str] = {
    "MESSAGE_EDIT": "1",
    "PIN_IN_CHAT": "2",
    "NEWSLETTER_EDIT": "3",
    "SENDER_REVOKE": "7",
    "ADMIN_REVOKE": "8",
}

WaNewsletterReactionEntry = dict[str, Any]
WaNewsletterPollVoteEntry = dict[str, Any]
WaNewsletterMessageUpdate = dict[str, Any]


@dataclass(frozen=True, slots=True)
class WaIncomingMessageKey:
    remote_jid: str = ""
    id: str = ""
    from_me: bool = False
    is_group: bool = False
    is_broadcast: bool = False
    is_newsletter: bool = False
    sender_device: int = 0
    server_id: int | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingMessageEvent:
    raw_node: BinaryNode | None = None
    key: WaIncomingMessageKey | None = None
    stanza_type: str | None = None
    offline: bool = False
    timestamp_seconds: int | None = None
    expiration_seconds: int | None = None
    message: MessageDict | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingNewsletterMessageUpdateEvent:
    raw_node: BinaryNode | None = None
    stanza_id: str | None = None
    chat_jid: str | None = None
    stanza_type: str | None = None
    offline: bool = False
    timestamp_seconds: int | None = None
    parent_message_server_id: int | None = None
    update: WaNewsletterMessageUpdate | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingUnhandledStanzaEvent:
    raw_node: BinaryNode | None = None
    stanza_id: str | None = None
    chat_jid: str | None = None
    stanza_type: str | None = None
    offline: bool = False
    reason: str = ""


@dataclass(frozen=True, slots=True)
class ProcessNewsletterMessageOptions:
    logger: Logger
    emit_incoming_message: Callable[[WaIncomingMessageEvent], None] | None = None
    emit_newsletter_message_update: (
        Callable[[WaIncomingNewsletterMessageUpdateEvent], None] | None
    ) = None
    emit_unhandled_stanza: Callable[[WaIncomingUnhandledStanzaEvent], None] | None = (
        None
    )


def process_newsletter_live_updates(
    notification: BinaryNode, options: ProcessNewsletterMessageOptions
) -> None:
    """Fan out one ``live_updates`` notification into per-message processing."""
    live_updates = find_node_child(notification, "live_updates")
    if live_updates is None:
        return
    messages_node = find_node_child(live_updates, "messages")
    if messages_node is None or not isinstance(messages_node.content, list):
        return
    from_jid = notification.attrs.get("from")
    outer_id = notification.attrs.get("id")
    messages_t = messages_node.attrs.get("t", notification.attrs.get("t"))
    for inner in messages_node.content:
        if inner.tag != "message":
            continue
        if not isinstance(inner.content, list) or len(inner.content) == 0:
            continue
        attrs = dict(inner.attrs)
        if from_jid is not None:
            attrs.setdefault("from", from_jid)
        if outer_id is not None:
            attrs.setdefault("id", outer_id)
        if messages_t is not None:
            attrs.setdefault("t", messages_t)
        process_incoming_newsletter_message(
            BinaryNode(tag="message", attrs=attrs, content=inner.content), options
        )


def process_incoming_newsletter_message(
    node: BinaryNode, options: ProcessNewsletterMessageOptions
) -> None:
    """Classify one newsletter stanza: aggregate update or plaintext message."""
    message_type = node.attrs.get("type")
    edit_attr = node.attrs.get("edit")
    emitted_aggregate = False

    reactions_envelope = find_node_child(node, "reactions")
    if reactions_envelope is not None:
        reactions = _parse_reaction_aggregate(reactions_envelope)
        if reactions is None:
            _emit_unhandled(node, options, "newsletter.invalid_reactions")
            return
        _emit_update(
            node,
            options,
            {
                "kind": "reaction",
                "isSender": node.attrs.get("is_sender") == "true",
                "revoked": False,
                "reactions": reactions,
            },
        )
        emitted_aggregate = True
    else:
        reaction_node = find_node_child(node, "reaction")
        if reaction_node is not None:
            revoked = (
                edit_attr == WA_EDIT_ATTRS["SENDER_REVOKE"]
                or message_type == "reaction_revoke"
            )
            code = reaction_node.attrs.get("code")
            _emit_update(
                node,
                options,
                {
                    "kind": "reaction",
                    "isSender": node.attrs.get("is_sender") == "true",
                    "revoked": revoked,
                    "reactions": [{"code": code}] if code is not None else [{}],
                },
            )
            emitted_aggregate = True

    votes_node = find_node_child(node, "votes")
    if votes_node is not None:
        votes = _parse_poll_votes(votes_node)
        if votes is None:
            _emit_unhandled(node, options, "newsletter.invalid_votes")
            return
        _emit_update(
            node,
            options,
            {
                "kind": "poll_vote",
                "isSender": node.attrs.get("is_sender") == "true",
                "votes": votes,
            },
        )
        emitted_aggregate = True

    counters = _parse_counters(node)
    if counters is not None:
        _emit_update(node, options, counters)
        emitted_aggregate = True

    if emitted_aggregate:
        return

    if edit_attr == WA_EDIT_ATTRS["ADMIN_REVOKE"]:
        _emit_update(node, options, {"kind": "revoke"})
        return

    if edit_attr == WA_EDIT_ATTRS["NEWSLETTER_EDIT"]:
        decoded = _decode_plaintext(node, options)
        if decoded is None:
            return
        plaintext, decoded_message = decoded
        _emit_update(
            node,
            options,
            {"kind": "edit", "plaintext": plaintext, "message": decoded_message},
        )
        return

    decoded = _decode_plaintext(node, options)
    if decoded is None:
        return
    _, decoded_message = decoded

    chat_jid = node.attrs.get("from")
    server_id = parse_optional_int(node.attrs.get("server_id"))
    expiration_seconds = pick_incoming_expiration_seconds(decoded_message)
    if options.emit_incoming_message is not None:
        options.emit_incoming_message(
            WaIncomingMessageEvent(
                raw_node=node,
                key=WaIncomingMessageKey(
                    remote_jid=chat_jid if chat_jid is not None else "",
                    id=node.attrs.get("id", ""),
                    from_me=node.attrs.get("is_sender") == "true",
                    is_group=False,
                    is_broadcast=False,
                    is_newsletter=True,
                    sender_device=0,
                    server_id=server_id,
                ),
                stanza_type=message_type,
                offline="offline" in node.attrs,
                timestamp_seconds=parse_optional_int(node.attrs.get("t")),
                expiration_seconds=expiration_seconds,
                message=decoded_message,
            )
        )


def _emit_update(
    node: BinaryNode,
    options: ProcessNewsletterMessageOptions,
    update: WaNewsletterMessageUpdate,
) -> None:
    if options.emit_newsletter_message_update is not None:
        options.emit_newsletter_message_update(
            WaIncomingNewsletterMessageUpdateEvent(
                raw_node=node,
                stanza_id=node.attrs.get("id"),
                chat_jid=node.attrs.get("from"),
                stanza_type=node.attrs.get("type"),
                offline="offline" in node.attrs,
                timestamp_seconds=parse_optional_int(node.attrs.get("t")),
                parent_message_server_id=parse_optional_int(
                    node.attrs.get("server_id")
                ),
                update=update,
            )
        )


def _emit_unhandled(
    node: BinaryNode, options: ProcessNewsletterMessageOptions, reason: str
) -> None:
    if options.emit_unhandled_stanza is not None:
        options.emit_unhandled_stanza(
            WaIncomingUnhandledStanzaEvent(
                raw_node=node,
                stanza_id=node.attrs.get("id"),
                chat_jid=node.attrs.get("from"),
                stanza_type=node.attrs.get("type"),
                offline="offline" in node.attrs,
                reason=reason,
            )
        )


def _decode_plaintext(
    node: BinaryNode, options: ProcessNewsletterMessageOptions
) -> tuple[bytes, MessageDict] | None:
    plaintext_node = find_node_child(node, WA_NODE_TAGS["PLAINTEXT"])
    if plaintext_node is None:
        _emit_unhandled(node, options, "newsletter.missing_plaintext")
        return None
    try:
        plaintext = decode_node_content_base64_or_bytes(
            plaintext_node.content, "newsletter.plaintext"
        )
        return plaintext, proto_message_to_dict(
            WAProto_pb2.Message.FromString(plaintext)
        )
    except Exception as error:
        options.logger.warn(
            "failed to decode newsletter plaintext message",
            {
                "id": node.attrs.get("id"),
                "from": node.attrs.get("from"),
                "type": node.attrs.get("type"),
                "message": str(to_error(error)),
            },
        )
        _emit_unhandled(node, options, "newsletter.decode_failed")
        return None


def _parse_poll_votes(votes_node: BinaryNode) -> list[WaNewsletterPollVoteEntry] | None:
    if not isinstance(votes_node.content, list):
        return None
    entries: list[WaNewsletterPollVoteEntry] = []
    with_count = 0
    without_count = 0
    for child in votes_node.content:
        if child.tag != "vote":
            continue
        if (
            not isinstance(child.content, (bytes, bytearray))
            or len(child.content) != 32
        ):
            return None
        raw_count = child.attrs.get("count")
        if raw_count is None:
            entries.append({"optionHash": bytes(child.content)})
            without_count += 1
            continue
        count = parse_optional_int(raw_count)
        if count is None or count < 1:
            return None
        entries.append({"optionHash": bytes(child.content), "count": count})
        with_count += 1
    if with_count > 0 and without_count > 0:
        return None
    if not entries:
        return None
    return entries


def _parse_counters(node: BinaryNode) -> WaNewsletterMessageUpdate | None:
    views = _parse_counter_attr(find_node_child(node, "views_count"))
    forwards = _parse_counter_attr(find_node_child(node, "forwards_count"))
    responses = _parse_counter_attr(find_node_child(node, "responses_count"))
    if views is None and forwards is None and responses is None:
        return None
    counters: WaNewsletterMessageUpdate = {"kind": "counters"}
    if views is not None:
        counters["views"] = views
    if forwards is not None:
        counters["forwards"] = forwards
    if responses is not None:
        counters["responses"] = responses
    return counters


def _parse_counter_attr(node: BinaryNode | None) -> int | None:
    if node is None:
        return None
    return parse_optional_int(node.attrs.get("count"))


def _parse_reaction_aggregate(
    envelope: BinaryNode,
) -> list[WaNewsletterReactionEntry] | None:
    if not isinstance(envelope.content, list):
        return None
    out: list[WaNewsletterReactionEntry] = []
    for child in envelope.content:
        if child.tag != "reaction":
            continue
        code = child.attrs.get("code")
        if not code:
            return None
        count = parse_optional_int(child.attrs.get("count"))
        if count is None or count < 1:
            return None
        out.append({"code": code, "count": count})
    if not out:
        return None
    return out
