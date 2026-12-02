"""Chatstate node builders (mirrors ``src/transport/node/builders/chatstate.ts``).

TEMPORARY: the tag strings below are verbatim copies of the
``WA_NODE_TAGS`` rows the oracle uses. They move to ``zapy._protocol`` once
that layer lands; the call-site shapes already match the canonical ones.
"""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol import defaults as _defaults
from zapy._transport.types import BinaryNode

# Verbatim ``src/protocol/nodes.ts`` (chatstate row).
_CHATSTATE_TAG: str = "chatstate"

# Verbatim chatstate child tags (``composing`` / ``paused``).
CHATSTATE_COMPOSING: str = "composing"
CHATSTATE_PAUSED: str = "paused"

# Verbatim ``src/protocol/presence.ts`` (chatstate media).
CHATSTATE_MEDIA_AUDIO: str = "audio"


def _split_jid(jid: str) -> tuple[str, str]:
    """Split ``user@server``; throws on a malformed JID like the oracle."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    return jid[:at_index], jid[at_index + 1 :]


def _is_broadcast_jid(jid: str) -> bool:
    return _split_jid(jid)[1] == _defaults.BROADCAST_SERVER


def _is_newsletter_jid(jid: str) -> bool:
    return _split_jid(jid)[1] == _defaults.NEWSLETTER_SERVER


@dataclass(frozen=True, slots=True)
class BuildChatstateNodeInput:
    """Typing/recording hint into one chat (``composing``/``paused``)."""

    jid: str = ""
    state: str = CHATSTATE_COMPOSING
    media: str | None = None


def build_chatstate_node(input: BuildChatstateNodeInput) -> BinaryNode:
    """Build ``<chatstate to=...><composing|paused [media]/></chatstate>``."""
    if _is_newsletter_jid(input.jid) or _is_broadcast_jid(input.jid):
        raise ValueError(f"chatstate is not supported for jid: {input.jid}")
    _split_jid(input.jid)
    if input.state != CHATSTATE_COMPOSING and input.media is not None:
        raise ValueError("chatstate media is only valid with composing state")
    child_attrs: dict[str, str] = {}
    if input.media is not None:
        child_attrs["media"] = input.media
    return BinaryNode(
        tag=_CHATSTATE_TAG,
        attrs={"to": input.jid},
        content=[BinaryNode(tag=input.state, attrs=child_attrs)],
    )


__all__ = [
    "BuildChatstateNodeInput",
    "CHATSTATE_COMPOSING",
    "CHATSTATE_MEDIA_AUDIO",
    "CHATSTATE_PAUSED",
    "build_chatstate_node",
]
