"""Ignore-key stanza filtering (mirrors ``src/client/messaging/ignore-key.ts``).

TEMPORARY (sibling layers not yet ported): the stanza-tag table below is a
verbatim copy of the ``WA_MESSAGE_TAGS`` / ``WA_NODE_TAGS`` rows used by the
oracle, and the JID helpers come from :mod:`zapy._message.messaging` (verbatim
ports of ``src/protocol/jid.ts``) until the protocol layer lands.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Literal

from zapy._message.messaging import is_own_account_jid, parse_jid_full
from zapy._transport.types import BinaryNode

WaIgnoreStanzaKind = Literal[
    "message", "receipt", "notification", "presence", "chatstate", "call"
]

_TAG_TO_KIND: dict[str, WaIgnoreStanzaKind] = {
    "message": "message",
    "receipt": "receipt",
    "notification": "notification",
    "presence": "presence",
    "chatstate": "chatstate",
    "call": "call",
}


@dataclass(frozen=True, slots=True)
class WaIgnoreKey:
    """Descriptor form of ``WaClient.ignoreKey``: fields AND, ``remote_jid`` ORs."""

    remote_jid: str | Sequence[str] | None = None
    from_me: bool | None = None
    id: str | None = None
    participant: str | None = None
    only: Sequence[WaIgnoreStanzaKind] | None = None


@dataclass(frozen=True, slots=True)
class WaIgnoreKeyContext:
    """Parsed view of an inbound stanza handed to a :class:`WaIgnoreKeyPredicate`."""

    kind: WaIgnoreStanzaKind = "message"
    remote_jid: str | None = None
    from_me: bool = False
    id: str | None = None
    participant: str | None = None


WaIgnoreKeyPredicate = Callable[[WaIgnoreKeyContext], bool]


@dataclass(frozen=True, slots=True)
class IgnoreKeyIdentity:
    """Own identity rows a filter reads (``WaAuthCredentials`` satisfies this)."""

    me_jid: str | None = None
    me_lid: str | None = None


def validate_ignore_key(descriptor: WaIgnoreKey) -> None:
    """Reject descriptors that could never match (or that match everything)."""
    if (
        descriptor.remote_jid is None
        and descriptor.from_me is None
        and descriptor.id is None
        and descriptor.participant is None
    ):
        raise ValueError("ignoreKey: at least one match field required")
    if (
        descriptor.remote_jid is not None
        and not isinstance(descriptor.remote_jid, str)
        and len(descriptor.remote_jid) == 0
    ):
        raise ValueError("ignoreKey: remoteJid array is empty")
    if descriptor.only is not None and len(descriptor.only) == 0:
        raise ValueError("ignoreKey: only array is empty")


def _try_parse_user_jid(jid: str | None) -> str | None:
    if not jid:
        return None
    try:
        return parse_jid_full(jid).user_jid
    except ValueError:
        return None


def _matches_any_jid(actual: str | None, candidates: Sequence[str]) -> bool:
    parsed_actual = _try_parse_user_jid(actual)
    if parsed_actual is None:
        return False
    for candidate in candidates:
        if _try_parse_user_jid(candidate) == parsed_actual:
            return True
    return False


def _collect_from_candidates(
    kind: WaIgnoreStanzaKind, attrs: dict[str, str]
) -> list[str]:
    candidates: list[str] = []
    if attrs.get("from") is not None:
        candidates.append(attrs["from"])
    if kind == "message":
        if attrs.get("sender_pn") is not None:
            candidates.append(attrs["sender_pn"])
        if attrs.get("sender_lid") is not None:
            candidates.append(attrs["sender_lid"])
    elif kind == "call" and attrs.get("sender_lid") is not None:
        candidates.append(attrs["sender_lid"])
    return candidates


def _collect_participant_candidates(
    kind: WaIgnoreStanzaKind, attrs: dict[str, str]
) -> list[str]:
    candidates: list[str] = []
    if attrs.get("participant") is not None:
        candidates.append(attrs["participant"])
    if kind == "message":
        if attrs.get("participant_pn") is not None:
            candidates.append(attrs["participant_pn"])
        if attrs.get("participant_lid") is not None:
            candidates.append(attrs["participant_lid"])
    return candidates


def extract_ignore_key_context(
    node: BinaryNode, me_jid: str | None
) -> WaIgnoreKeyContext | None:
    """Parse a stanza into its ignore-key view; ``None`` when not addressable."""
    kind = _TAG_TO_KIND.get(node.tag)
    if kind is None:
        return None
    attrs = node.attrs
    from_candidates = _collect_from_candidates(kind, attrs)
    from_me = False
    if me_jid is not None:
        try:
            me_user = parse_jid_full(me_jid).user
        except ValueError:
            me_user = None
        if me_user is not None:
            for candidate in from_candidates:
                try:
                    candidate_user = parse_jid_full(candidate).user
                except ValueError:
                    continue
                if candidate_user == me_user:
                    from_me = True
                    break
    return WaIgnoreKeyContext(
        kind=kind,
        remote_jid=_try_parse_user_jid(attrs.get("from")) or attrs.get("from"),
        from_me=from_me,
        id=attrs.get("id"),
        participant=_try_parse_user_jid(attrs.get("participant"))
        or attrs.get("participant"),
    )


def matches_ignore_key(
    node: BinaryNode, descriptor: WaIgnoreKey, me_jid: str | None
) -> bool:
    """Pure matcher: ``True`` when ``node`` satisfies every descriptor field."""
    ctx = extract_ignore_key_context(node, me_jid)
    if ctx is None:
        return False
    if descriptor.only is not None and ctx.kind not in descriptor.only:
        return False

    attrs = node.attrs
    from_candidates = _collect_from_candidates(ctx.kind, attrs)

    if descriptor.remote_jid is not None:
        candidates: Sequence[str]
        if isinstance(descriptor.remote_jid, str):
            candidates = (descriptor.remote_jid,)
        else:
            candidates = descriptor.remote_jid
        matched = any(
            _matches_any_jid(candidate_from, candidates)
            for candidate_from in from_candidates
        )
        if not matched:
            return False

    if descriptor.participant is not None:
        participant_candidates = _collect_participant_candidates(ctx.kind, attrs)
        matched_participant = any(
            _matches_any_jid(candidate, (descriptor.participant,))
            for candidate in participant_candidates
        )
        if not matched_participant:
            return False

    if descriptor.id is not None and ctx.id != descriptor.id:
        return False

    if descriptor.from_me is not None and descriptor.from_me != ctx.from_me:
        return False

    return True


def _is_own_peer_message(node: BinaryNode, me: IgnoreKeyIdentity | None) -> bool:
    if node.tag != "message" or node.attrs.get("category") != "peer" or not me:
        return False
    sender = node.attrs.get("from")
    return bool(
        sender
        and _try_parse_user_jid(sender) is not None
        and is_own_account_jid(sender, me.me_jid, me.me_lid)
    )


WaIgnoreKeyInput = WaIgnoreKey | WaIgnoreKeyPredicate


def create_ignore_key_filter(
    ignore_input: WaIgnoreKeyInput,
    get_me: Callable[[], IgnoreKeyIdentity | None],
) -> Callable[[BinaryNode], bool]:
    """Build a stanza filter dropping ignored stanzas (own peer traffic kept)."""
    if isinstance(ignore_input, WaIgnoreKey):
        descriptor = ignore_input

        def _descriptor_filter(node: BinaryNode) -> bool:
            me = get_me()
            return not _is_own_peer_message(node, me) and matches_ignore_key(
                node, descriptor, me.me_jid if me is not None else None
            )

        return _descriptor_filter

    predicate = ignore_input

    def _predicate_filter(node: BinaryNode) -> bool:
        me = get_me()
        if _is_own_peer_message(node, me):
            return False
        ctx = extract_ignore_key_context(node, me.me_jid if me is not None else None)
        return ctx is not None and predicate(ctx)

    return _predicate_filter


__all__ = [
    "IgnoreKeyIdentity",
    "WaIgnoreKey",
    "WaIgnoreKeyContext",
    "WaIgnoreKeyInput",
    "WaIgnoreKeyPredicate",
    "WaIgnoreStanzaKind",
    "create_ignore_key_filter",
    "extract_ignore_key_context",
    "matches_ignore_key",
    "validate_ignore_key",
]
