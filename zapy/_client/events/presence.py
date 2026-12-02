"""Presence stanza parser (``src/client/events/presence.ts``)."""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol import defaults as _defaults
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int

# Mirrors ``WA_PRESENCE_TYPES`` / ``WA_PRESENCE_LAST_SENTINELS`` in
# ``src/protocol/presence.ts``.
_PRESENCE_AVAILABLE = "available"
_PRESENCE_UNAVAILABLE = "unavailable"
_LAST_DENY = "deny"
_LAST_NONE = "none"
_LAST_ERROR = "error"


@dataclass(frozen=True, slots=True)
class PresenceLastSeen:
    """Peer last-seen disclosure: a timestamp, a privacy sentinel, or unknown."""

    kind: str
    unix_seconds: int | None = None


@dataclass(frozen=True, slots=True)
class ParsedPresence:
    """A ``<presence>`` stanza, split into user and group variants."""

    type: str
    last_seen: PresenceLastSeen | None = None
    group_online_count: int | None = None


def _is_group_jid(jid: str) -> bool:
    server = jid.rsplit("@", 1)[-1] if "@" in jid else ""
    return server == _defaults.GROUP_SERVER


def _parse_last_seen(value: str) -> PresenceLastSeen:
    if value == _LAST_DENY:
        return PresenceLastSeen(kind="privacy_denied")
    if value == _LAST_NONE:
        return PresenceLastSeen(kind="never_online")
    if value == _LAST_ERROR:
        return PresenceLastSeen(kind="unknown")
    unix_seconds = parse_optional_int(value)
    if unix_seconds is None:
        return PresenceLastSeen(kind="unknown")
    return PresenceLastSeen(kind="timestamp", unix_seconds=unix_seconds)


def parse_presence_node(node: BinaryNode) -> ParsedPresence:
    """Parse a ``<presence>`` stanza into its user or group variant."""
    from_jid = node.attrs.get("from")
    is_group = from_jid is not None and _is_group_jid(from_jid)
    type_: str = (
        _PRESENCE_UNAVAILABLE
        if node.attrs.get("type") == _PRESENCE_UNAVAILABLE
        else _PRESENCE_AVAILABLE
    )
    if is_group:
        count = parse_optional_int(node.attrs.get("count"))
        if count is not None:
            return ParsedPresence(type=type_, group_online_count=count)
        if type_ == _PRESENCE_UNAVAILABLE:
            return ParsedPresence(type=type_, group_online_count=0)
        return ParsedPresence(type=type_)
    last = node.attrs.get("last")
    if type_ == _PRESENCE_UNAVAILABLE and last is not None:
        return ParsedPresence(type=type_, last_seen=_parse_last_seen(last))
    return ParsedPresence(type=type_)
