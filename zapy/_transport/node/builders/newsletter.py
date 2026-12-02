"""Newsletter node builders (mirrors ``builders/newsletter.ts``).

TEMPORARY: the edit-attr strings below are verbatim copies of the
``WA_EDIT_ATTRS`` rows the oracle uses. They move to ``zapy._protocol`` once
that layer lands; the call-site shapes already match the canonical ones.
"""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode

# Verbatim ``src/protocol/message.ts`` (newsletter edit markers).
NEWSLETTER_EDIT_ATTR: str = "3"
SENDER_REVOKE_EDIT_ATTR: str = "7"
ADMIN_REVOKE_EDIT_ATTR: str = "8"

# Newsletter message kinds (mirrors ``BuildNewsletterMessageInput``).
NEWSLETTER_MESSAGE_TEXT: str = "text"
NEWSLETTER_MESSAGE_MEDIA: str = "media"
NEWSLETTER_MESSAGE_EDIT_TEXT: str = "edit-text"
NEWSLETTER_MESSAGE_EDIT_MEDIA: str = "edit-media"
NEWSLETTER_MESSAGE_REACTION: str = "reaction"
NEWSLETTER_MESSAGE_REACTION_REVOKE: str = "reaction-revoke"
NEWSLETTER_MESSAGE_REVOKE: str = "revoke"
NEWSLETTER_MESSAGE_POLL_CREATION: str = "poll-creation"
NEWSLETTER_MESSAGE_POLL_VOTE: str = "poll-vote"


@dataclass(frozen=True, slots=True)
class NewsletterMessageBase:
    """Shared addressing for newsletter message stanzas."""

    to: str = ""
    additional_attributes: dict[str, str] | None = None


@dataclass(frozen=True, slots=True)
class BuildNewsletterMessageInput:
    """One newsletter message/reaction/poll/revoke send.

    ``kind`` selects the shape; only the fields each kind needs are read:
    new sends use ``id``, edits use ``parent_message_id``, replies and votes
    use ``parent_message_server_id``, media kinds use ``plaintext`` plus
    ``media_type``/``media_handle``, reactions use ``reaction_code``, votes
    use ``votes``, and poll creation may set ``content_type``.
    """

    kind: str = NEWSLETTER_MESSAGE_TEXT
    to: str = ""
    id: str | None = None
    parent_message_id: str | None = None
    parent_message_server_id: int | None = None
    plaintext: bytes = b""
    media_type: str | None = None
    media_handle: str | None = None
    reaction_code: str | None = None
    votes: tuple[bytes, ...] = ()
    content_type: str | None = None
    additional_attributes: dict[str, str] | None = None


def _plaintext_child(plaintext: bytes, media_type: str | None = None) -> BinaryNode:
    attrs: dict[str, str] = {}
    if media_type:
        attrs["mediatype"] = media_type
    return BinaryNode(
        tag=WA_NODE_TAGS["PLAINTEXT"], attrs=attrs, content=bytes(plaintext)
    )


def _poll_meta_child(poll_type: str, content_type: str | None = None) -> BinaryNode:
    attrs: dict[str, str] = {"polltype": poll_type}
    if content_type:
        attrs["contenttype"] = content_type
    return BinaryNode(tag="meta", attrs=attrs)


def build_newsletter_message_node(input: BuildNewsletterMessageInput) -> BinaryNode:
    """Build the ``<message to>`` stanza for one newsletter send."""
    attrs: dict[str, str] = {"to": input.to}
    content: list[BinaryNode] | None = None
    kind = input.kind
    if kind == NEWSLETTER_MESSAGE_TEXT:
        assert input.id is not None
        attrs["id"] = input.id
        attrs["type"] = "text"
        content = [_plaintext_child(input.plaintext)]
    elif kind == NEWSLETTER_MESSAGE_MEDIA:
        assert input.id is not None
        attrs["id"] = input.id
        attrs["type"] = "media"
        if input.media_handle:
            attrs["media_id"] = input.media_handle
        content = [_plaintext_child(input.plaintext, input.media_type)]
    elif kind == NEWSLETTER_MESSAGE_EDIT_TEXT:
        assert input.parent_message_id is not None
        attrs["id"] = input.parent_message_id
        attrs["type"] = "text"
        attrs["edit"] = NEWSLETTER_EDIT_ATTR
        content = [_plaintext_child(input.plaintext)]
    elif kind == NEWSLETTER_MESSAGE_EDIT_MEDIA:
        assert input.parent_message_id is not None
        attrs["id"] = input.parent_message_id
        attrs["type"] = "media"
        attrs["edit"] = NEWSLETTER_EDIT_ATTR
        content = [_plaintext_child(input.plaintext, input.media_type)]
    elif kind == NEWSLETTER_MESSAGE_REACTION:
        assert input.id is not None and input.parent_message_server_id is not None
        attrs["id"] = input.id
        attrs["server_id"] = str(input.parent_message_server_id)
        attrs["type"] = "reaction"
        assert input.reaction_code is not None
        content = [BinaryNode(tag="reaction", attrs={"code": input.reaction_code})]
    elif kind == NEWSLETTER_MESSAGE_REACTION_REVOKE:
        assert input.id is not None and input.parent_message_server_id is not None
        attrs["id"] = input.id
        attrs["server_id"] = str(input.parent_message_server_id)
        attrs["type"] = "reaction"
        attrs["edit"] = SENDER_REVOKE_EDIT_ATTR
        content = [BinaryNode(tag="reaction", attrs={})]
    elif kind == NEWSLETTER_MESSAGE_REVOKE:
        assert input.parent_message_id is not None
        attrs["id"] = input.parent_message_id
        attrs["type"] = "text"
        attrs["edit"] = ADMIN_REVOKE_EDIT_ATTR
        content = [BinaryNode(tag=WA_NODE_TAGS["PLAINTEXT"], attrs={})]
    elif kind == NEWSLETTER_MESSAGE_POLL_CREATION:
        assert input.id is not None
        attrs["id"] = input.id
        attrs["type"] = "poll"
        content = [
            _plaintext_child(input.plaintext),
            _poll_meta_child("creation", input.content_type),
        ]
    elif kind == NEWSLETTER_MESSAGE_POLL_VOTE:
        if len(input.votes) == 0:
            raise ValueError("newsletter poll vote requires at least one vote payload")
        assert input.id is not None and input.parent_message_server_id is not None
        attrs["id"] = input.id
        attrs["server_id"] = str(input.parent_message_server_id)
        attrs["type"] = "poll"
        content = [
            BinaryNode(
                tag="votes",
                attrs={},
                content=[
                    BinaryNode(tag="vote", attrs={}, content=bytes(vote))
                    for vote in input.votes
                ],
            ),
            _poll_meta_child("vote", input.content_type),
        ]
    else:
        raise ValueError(f"unknown newsletter message kind: {kind}")
    if input.additional_attributes:
        attrs.update(input.additional_attributes)
    return BinaryNode(tag="message", attrs=attrs, content=content)


@dataclass(frozen=True, slots=True)
class BuildNewsletterViewReceiptInput:
    """View receipt for delivered newsletter items."""

    to: str = ""
    id: str = ""
    item_server_ids: tuple[int, ...] = ()


def build_newsletter_view_receipt_node(
    input: BuildNewsletterViewReceiptInput,
) -> BinaryNode:
    """Build the ``<receipt type=view><list><item server_id/>`` stanza."""
    if len(input.item_server_ids) == 0:
        raise ValueError("newsletter view receipt requires at least one item")
    return BinaryNode(
        tag="receipt",
        attrs={"to": input.to, "id": input.id, "type": "view"},
        content=[
            BinaryNode(
                tag="list",
                attrs={},
                content=[
                    BinaryNode(tag="item", attrs={"server_id": str(server_id)})
                    for server_id in input.item_server_ids
                ],
            )
        ],
    )


def build_newsletter_subscribe_live_updates_iq(newsletter_jid: str) -> BinaryNode:
    """Build the ``live_updates`` subscribe IQ for a newsletter."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        newsletter_jid,
        WA_XMLNS["NEWSLETTER"],
        [BinaryNode(tag="live_updates", attrs={})],
    )


@dataclass(frozen=True, slots=True)
class BuildNewsletterMessagesInput:
    """Newsletter message history page: count plus one cursor."""

    newsletter_jid: str = ""
    count: int = 0
    before: int | None = None
    after: int | None = None
    view_role: str | None = None


def build_newsletter_messages_iq(input: BuildNewsletterMessagesInput) -> BinaryNode:
    """Build the newsletter ``<messages>`` history IQ."""
    attrs: dict[str, str] = {
        "type": "jid",
        "jid": input.newsletter_jid,
        "count": str(input.count),
    }
    if input.before is not None:
        attrs["before"] = str(input.before)
    elif input.after is not None:
        attrs["after"] = str(input.after)
    if input.view_role:
        attrs["view_role"] = input.view_role
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["NEWSLETTER"],
        [BinaryNode(tag="messages", attrs=attrs)],
    )


@dataclass(frozen=True, slots=True)
class BuildNewsletterMessageUpdatesInput:
    """Newsletter message updates page: count plus a before/after cursor."""

    newsletter_jid: str = ""
    count: int = 0
    since: int | None = None
    before: int | None = None
    after: int | None = None


def build_newsletter_message_updates_iq(
    input: BuildNewsletterMessageUpdatesInput,
) -> BinaryNode:
    """Build the newsletter ``<message_updates>`` IQ."""
    if input.before is None and input.after is None:
        raise ValueError("newsletter message updates require before or after")
    attrs: dict[str, str] = {"count": str(input.count)}
    if input.since is not None:
        attrs["since"] = str(input.since)
    if input.before is not None:
        attrs["before"] = str(input.before)
    elif input.after is not None:
        attrs["after"] = str(input.after)
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        input.newsletter_jid,
        WA_XMLNS["NEWSLETTER"],
        [BinaryNode(tag="message_updates", attrs=attrs)],
    )


__all__ = [
    "ADMIN_REVOKE_EDIT_ATTR",
    "NEWSLETTER_EDIT_ATTR",
    "NEWSLETTER_MESSAGE_EDIT_MEDIA",
    "NEWSLETTER_MESSAGE_EDIT_TEXT",
    "NEWSLETTER_MESSAGE_MEDIA",
    "NEWSLETTER_MESSAGE_POLL_CREATION",
    "NEWSLETTER_MESSAGE_POLL_VOTE",
    "NEWSLETTER_MESSAGE_REACTION",
    "NEWSLETTER_MESSAGE_REACTION_REVOKE",
    "NEWSLETTER_MESSAGE_REVOKE",
    "NEWSLETTER_MESSAGE_TEXT",
    "SENDER_REVOKE_EDIT_ATTR",
    "BuildNewsletterMessageInput",
    "BuildNewsletterMessageUpdatesInput",
    "BuildNewsletterMessagesInput",
    "BuildNewsletterViewReceiptInput",
    "NewsletterMessageBase",
    "build_newsletter_message_node",
    "build_newsletter_message_updates_iq",
    "build_newsletter_messages_iq",
    "build_newsletter_subscribe_live_updates_iq",
    "build_newsletter_view_receipt_node",
]
