"""Profile node builders (mirrors ``src/transport/node/builders/profile.ts``).

TEMPORARY: the addressing-mode string below is a verbatim copy of the
``WA_ADDRESSING_MODES`` row the oracle uses. It moves to ``zapy._protocol``
once that layer lands; the call-site shapes already match the canonical ones.
"""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode

# Verbatim ``src/protocol/message.ts`` (addressing mode used for lookups).
WA_ADDRESSING_MODE_LID: str = "lid"


def build_get_profile_picture_iq(
    target_jid: str,
    type: str = "preview",
    existing_id: str | None = None,
    privacy_token_node: BinaryNode | None = None,
) -> BinaryNode:
    """Build the profile-picture URL query IQ for one JID."""
    picture_attrs: dict[str, str] = {"type": type, "query": "url"}
    if existing_id:
        picture_attrs["id"] = existing_id
    picture_node = BinaryNode(
        tag=WA_NODE_TAGS["PICTURE"],
        attrs=picture_attrs,
        content=[privacy_token_node] if privacy_token_node is not None else None,
    )
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["PROFILE_PICTURE"],
        [picture_node],
        attrs={"target": target_jid},
    )


def build_set_profile_picture_iq(
    image_bytes: bytes | bytearray, target_jid: str | None = None
) -> BinaryNode:
    """Build the profile-picture upload IQ (optionally targeting a JID)."""
    attrs: dict[str, str] = {}
    if target_jid:
        attrs["target"] = target_jid
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["PROFILE_PICTURE"],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["PICTURE"],
                attrs={"type": "image"},
                content=bytes(image_bytes),
            )
        ],
        attrs=attrs,
    )


def build_delete_profile_picture_iq(target_jid: str | None = None) -> BinaryNode:
    """Build the profile-picture delete IQ (optionally targeting a JID)."""
    attrs: dict[str, str] = {}
    if target_jid:
        attrs["target"] = target_jid
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["PROFILE_PICTURE"],
        None,
        attrs=attrs,
    )


def build_set_status_iq(text: str) -> BinaryNode:
    """Build the text-status (about) write IQ."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["STATUS"],
        [BinaryNode(tag=WA_NODE_TAGS["STATUS"], attrs={}, content=text)],
    )


def build_get_disappearing_mode_usync_query_node() -> BinaryNode:
    """Build the ``<disappearing_mode>`` usync protocol node."""
    return BinaryNode(tag=WA_NODE_TAGS["DISAPPEARING_MODE"], attrs={})


def build_set_disappearing_mode_iq(duration_seconds: int) -> BinaryNode:
    """Build the disappearing-mode duration write IQ."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["DISAPPEARING_MODE"],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["DISAPPEARING_MODE"],
                attrs={"duration": str(duration_seconds)},
            )
        ],
    )


def build_get_text_status_usync_query_node() -> BinaryNode:
    """Build the ``<text_status>`` usync protocol node."""
    return BinaryNode(tag=WA_NODE_TAGS["TEXT_STATUS"], attrs={})


def build_get_username_usync_query_node() -> BinaryNode:
    """Build the ``<username>`` usync protocol node."""
    return BinaryNode(tag=WA_NODE_TAGS["USERNAME"], attrs={})


def build_username_lookup_usync_query_nodes() -> list[BinaryNode]:
    """Build the username-lookup protocol nodes (``contact`` + ``business``)."""
    return [
        BinaryNode(
            tag=WA_NODE_TAGS["CONTACT"],
            attrs={"addressing_mode": WA_ADDRESSING_MODE_LID},
        ),
        BinaryNode(
            tag=WA_NODE_TAGS["BUSINESS"],
            attrs={},
            content=[BinaryNode(tag="verified_name", attrs={})],
        ),
    ]


@dataclass(frozen=True, slots=True)
class BuildUsernameLookupContactNodeInput:
    """The ``<contact>`` child identifying a username lookup by handle."""

    username: str = ""
    username_key: str | None = None


def build_username_lookup_contact_node(
    input: BuildUsernameLookupContactNodeInput,
) -> BinaryNode:
    """Build the ``<contact username [pin]>`` username-lookup child."""
    attrs: dict[str, str] = {"username": input.username}
    if input.username_key:
        attrs["pin"] = input.username_key
    return BinaryNode(tag=WA_NODE_TAGS["CONTACT"], attrs=attrs)


def build_get_status_usync_query_nodes() -> list[BinaryNode]:
    """Build the status-lookup protocol nodes (contact + status + picture)."""
    return [
        BinaryNode(tag=WA_NODE_TAGS["CONTACT"], attrs={}),
        BinaryNode(tag=WA_NODE_TAGS["STATUS"], attrs={}),
        BinaryNode(tag=WA_NODE_TAGS["PICTURE"], attrs={}),
    ]


__all__ = [
    "BuildUsernameLookupContactNodeInput",
    "build_delete_profile_picture_iq",
    "build_get_disappearing_mode_usync_query_node",
    "build_get_profile_picture_iq",
    "build_get_status_usync_query_nodes",
    "build_get_text_status_usync_query_node",
    "build_get_username_usync_query_node",
    "build_set_disappearing_mode_iq",
    "build_set_profile_picture_iq",
    "build_set_status_iq",
    "build_username_lookup_contact_node",
    "build_username_lookup_usync_query_nodes",
]
