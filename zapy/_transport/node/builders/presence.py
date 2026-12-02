"""Presence node builders (mirrors ``src/transport/node/builders/presence.ts``).

TEMPORARY: the presence/chatstate tag and type strings below are verbatim
copies of the ``WA_PRESENCE_TYPES`` / ``WA_NODE_TAGS`` rows the oracle uses.
They move to ``zapy._protocol`` once that layer lands; the call-site shapes
already match the canonical ones.
"""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol import defaults as _defaults
from zapy._transport.types import BinaryNode

# Verbatim ``src/protocol/presence.ts``.
WA_PRESENCE_AVAILABLE: str = "available"
WA_PRESENCE_UNAVAILABLE: str = "unavailable"
WA_PRESENCE_SUBSCRIBE: str = "subscribe"

# Verbatim ``src/protocol/nodes.ts`` (presence row).
_PRESENCE_TAG: str = "presence"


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


def is_group_jid(jid: str) -> bool:
    """Whether ``jid`` is in the ``@g.us`` server (mirrors ``isGroupJid``)."""
    return _split_jid(jid)[1] == _defaults.GROUP_SERVER


@dataclass(frozen=True, slots=True)
class BuildPresenceNodeInput:
    """Own presence broadcast (``available``/``unavailable`` + display name)."""

    type: str | None = None
    name: str | None = None


def build_presence_node(input: BuildPresenceNodeInput | None = None) -> BinaryNode:
    """Build ``<presence [type] [name]/>`` for the current account."""
    attrs: dict[str, str] = {}
    if input is not None:
        if input.type is not None:
            attrs["type"] = input.type
        if input.name is not None:
            attrs["name"] = input.name
    return BinaryNode(tag=_PRESENCE_TAG, attrs=attrs)


@dataclass(frozen=True, slots=True)
class BuildPresenceSubscribeNodeInput:
    """Presence subscription for one chat, plus an optional tctoken child."""

    jid: str = ""
    name: str | None = None
    context: str | None = None
    privacy_token_node: BinaryNode | None = None


def build_presence_subscribe_node(input: BuildPresenceSubscribeNodeInput) -> BinaryNode:
    """Build ``<presence type=subscribe to=.../>`` for a chat JID."""
    if _is_newsletter_jid(input.jid) or _is_broadcast_jid(input.jid):
        raise ValueError(f"presence subscribe is not supported for jid: {input.jid}")
    _split_jid(input.jid)
    attrs: dict[str, str] = {"type": WA_PRESENCE_SUBSCRIBE, "to": input.jid}
    if input.name is not None:
        attrs["name"] = input.name
    if input.context is not None:
        attrs["context"] = input.context
    content = (
        [input.privacy_token_node] if input.privacy_token_node is not None else None
    )
    return BinaryNode(tag=_PRESENCE_TAG, attrs=attrs, content=content)


__all__ = [
    "BuildPresenceNodeInput",
    "BuildPresenceSubscribeNodeInput",
    "WA_PRESENCE_AVAILABLE",
    "WA_PRESENCE_SUBSCRIBE",
    "WA_PRESENCE_UNAVAILABLE",
    "build_presence_node",
    "build_presence_subscribe_node",
    "is_group_jid",
]
