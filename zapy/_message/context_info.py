"""Quote/forward/mention context plumbing (mirrors ``src/message/context-info.ts``).

Messages are plain ``dict`` trees mirroring ``Proto.IMessage`` (see
``zapy._message.encode.content.MessageDict``): field names are the camelCase
protobuf names and presence is tested with ``is not None``.

TEMPORARY (sibling layers not yet ported): :func:`to_user_jid` and
:func:`is_group_or_broadcast_jid` are verbatim ports of the used parts of
``src/protocol/jid.ts``. They move to ``zapy._protocol.jid`` once it lands;
the call sites already match the canonical shapes.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from zapy._message.encode.content import (
    MessageDict,
    unwrap_message,
    unwrap_message_once,
)

# Verbatim ``src/protocol/defaults.ts`` server names used by the JID helpers.
_HOST_DOMAIN = "s.whatsapp.net"
_GROUP_SERVER = "g.us"
_BROADCAST_SERVER = "broadcast"


def _is_jid_type(jid: str, server: str) -> bool:
    return jid.endswith(f"@{server}")


def to_user_jid(jid: str) -> str:
    """Strip the ``:device`` segment, returning the bare ``user@server`` form."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    colon_index = jid.find(":")
    if colon_index == -1 or colon_index > at_index:
        return jid
    user = jid[:colon_index]
    server = jid[at_index + 1 :]
    device = jid[colon_index + 1 : at_index]
    if not device or not device.isdigit():
        raise ValueError(f"invalid jid device: {jid}")
    return f"{user}@{server}"


def is_group_or_broadcast_jid(jid: str) -> bool:
    """Whether the JID lives on the group or broadcast server."""
    return _is_jid_type(jid, _GROUP_SERVER) or _is_jid_type(jid, _BROADCAST_SERVER)


@dataclass(frozen=True, slots=True)
class WaSendContextInfo:
    """Friendly context fields; built into a ``ContextInfo`` dict."""

    quoted_message_id: str | None = None
    quoted_participant: str | None = None
    quoted_remote_jid: str | None = None
    quoted_message: MessageDict | None = None
    is_forwarded: bool | None = None
    forwarding_score: int | None = None
    mentioned_jids: tuple[str, ...] | None = None
    is_spoiler: bool | None = None
    expiration_seconds: int | None = None
    ephemeral_setting_timestamp: int | None = None
    disappearing_mode_initiator: int | None = None
    disappearing_mode_trigger: int | None = None
    group_subject: str | None = None
    parent_group_jid: str | None = None
    raw: MessageDict | None = None


@dataclass(frozen=True, slots=True)
class WaQuoteRef:
    """Anything that identifies a quoted message."""

    id: str | None = None
    participant: str | None = None
    remote_jid: str | None = None
    from_me: bool | None = None
    message: MessageDict | None = None


def build_context_info_proto(input: WaSendContextInfo) -> MessageDict:
    """Map friendly fields onto a ``ContextInfo`` dict (verbatim field map)."""
    ctx: MessageDict = {}
    if input.quoted_message_id is not None:
        ctx["stanzaId"] = input.quoted_message_id
    if input.quoted_participant is not None:
        ctx["participant"] = input.quoted_participant
    if input.quoted_remote_jid is not None:
        ctx["remoteJid"] = input.quoted_remote_jid
    if input.quoted_message is not None:
        ctx["quotedMessage"] = input.quoted_message
    if input.is_forwarded is not None:
        ctx["isForwarded"] = input.is_forwarded
    if input.forwarding_score is not None:
        ctx["forwardingScore"] = input.forwarding_score
    if input.mentioned_jids:
        ctx["mentionedJid"] = list(input.mentioned_jids)
    if input.is_spoiler is not None:
        ctx["isSpoiler"] = input.is_spoiler
    if input.expiration_seconds is not None:
        ctx["expiration"] = input.expiration_seconds
    if input.ephemeral_setting_timestamp is not None:
        ctx["ephemeralSettingTimestamp"] = input.ephemeral_setting_timestamp
    if (
        input.disappearing_mode_initiator is not None
        or input.disappearing_mode_trigger is not None
    ):
        mode: MessageDict = {}
        if input.disappearing_mode_initiator is not None:
            mode["initiator"] = input.disappearing_mode_initiator
        if input.disappearing_mode_trigger is not None:
            mode["trigger"] = input.disappearing_mode_trigger
        ctx["disappearingMode"] = mode
    if input.group_subject is not None:
        ctx["groupSubject"] = input.group_subject
    if input.parent_group_jid is not None:
        ctx["parentGroupJid"] = input.parent_group_jid
    if input.raw is not None:
        ctx.update(input.raw)
    return ctx


def apply_context_info(
    message: MessageDict, ctx: WaSendContextInfo | None
) -> MessageDict:
    """Merge ``ctx`` into the ``contextInfo`` of the first content submessage.

    A message inside an envelope (``ephemeralMessage``, ``audioStickerMessage``,
    ...) is written at the inner message. The input is never mutated: only the
    path down to the target is copied.
    """
    if ctx is None:
        return message
    proto = build_context_info_proto(ctx)
    if not proto:
        return message
    return _merge_context_info(message, proto)


_ENVELOPE_FIELD_NAMES: tuple[str, ...] = (
    "ephemeralMessage",
    "groupMentionedMessage",
    "botInvokeMessage",
    "deviceSentMessage",
    "viewOnceMessage",
    "viewOnceMessageV2",
    "documentWithCaptionMessage",
    "groupStatusMessage",
    "groupStatusMessageV2",
    "botForwardedMessage",
    "lottieStickerMessage",
    "audioStickerMessage",
)


def _merge_context_info(message: MessageDict, overlay: MessageDict) -> MessageDict:
    if unwrap_message_once(message) is not None:
        for name in _ENVELOPE_FIELD_NAMES:
            envelope = message.get(name)
            if isinstance(envelope, dict) and isinstance(envelope.get("message"), dict):
                out = dict(message)
                envelope_copy = dict(envelope)
                envelope_copy["message"] = _merge_context_info(
                    envelope["message"], overlay
                )
                out[name] = envelope_copy
                return out
    nxt = dict(message)
    if (
        isinstance(nxt.get("conversation"), str)
        and nxt.get("extendedTextMessage") is None
    ):
        nxt["extendedTextMessage"] = {"text": nxt.pop("conversation")}
    if not nxt:
        nxt["extendedTextMessage"] = {}
    key = _pick_context_info_key(nxt)
    if key is None:
        raise ValueError("cannot apply contextInfo: no compatible submessage found")
    target = dict(nxt[key])
    target["contextInfo"] = {**(target.get("contextInfo") or {}), **overlay}
    nxt[key] = target
    return nxt


def _pick_context_info_key(message: MessageDict) -> str | None:
    for key, value in message.items():
        if key == "messageContextInfo":
            continue
        if isinstance(value, dict):
            return key
    return None


def pick_incoming_expiration_seconds(message: MessageDict | None) -> int | None:
    """Read ``contextInfo.expiration`` off the first submessage carrying it."""
    if message is None:
        return None
    inner = unwrap_message(message)
    for value in inner.values():
        if not isinstance(value, dict):
            continue
        ctx = value.get("contextInfo")
        if not isinstance(ctx, dict):
            continue
        expiration = ctx.get("expiration")
        if expiration is None:
            continue
        assert isinstance(expiration, int)
        return expiration
    return None


def pick_incoming_ephemeral_setting_timestamp(
    message: MessageDict | None,
) -> int | None:
    """Read ``contextInfo.ephemeralSettingTimestamp`` like the expiration pick."""
    if message is None:
        return None
    inner = unwrap_message(message)
    for value in inner.values():
        if not isinstance(value, dict):
            continue
        ctx = value.get("contextInfo")
        if not isinstance(ctx, dict):
            continue
        stamp = ctx.get("ephemeralSettingTimestamp")
        if stamp is None:
            continue
        return _long_to_number(stamp)
    return None


def get_context_info(message: MessageDict) -> MessageDict | None:
    """Read the ``contextInfo`` off a message's first content submessage."""
    inner = unwrap_message(message)
    key = _pick_context_info_key(inner)
    if key is None:
        return None
    ctx = inner[key].get("contextInfo")
    return ctx if isinstance(ctx, dict) else None


def proto_message_to_dict(message: Any) -> MessageDict:
    """Convert a decoded protobuf message into a ``MessageDict``.

    Only set fields are included (matching what ``Proto.IMessage`` decode
    produces in TS); ``bytes`` stay ``bytes`` and enums stay ``int``.
    """
    out: MessageDict = {}
    for field, value in message.ListFields():
        if field.is_repeated:
            if field.message_type is not None:
                out[field.name] = [proto_message_to_dict(item) for item in value]
            elif field.type == field.TYPE_BYTES:
                out[field.name] = [bytes(item) for item in value]
            else:
                out[field.name] = list(value)
        elif field.message_type is not None:
            out[field.name] = proto_message_to_dict(value)
        elif field.type == field.TYPE_BYTES:
            out[field.name] = bytes(value)
        else:
            out[field.name] = value
    return out


def _long_to_number(value: Any) -> int:
    """Collapse a protobuf int64 (or a ``to_number()`` long) to ``int``."""
    if value is None:
        return 0
    if isinstance(value, int):
        return value
    to_number = getattr(value, "to_number", None)
    if callable(to_number):
        return int(to_number())
    return int(value)


_CONTEXT_INFO_FIELDS: tuple[str, ...] = (
    "quoted_message_id",
    "quoted_participant",
    "quoted_remote_jid",
    "quoted_message",
    "is_forwarded",
    "forwarding_score",
    "mentioned_jids",
    "is_spoiler",
    "expiration_seconds",
    "ephemeral_setting_timestamp",
    "disappearing_mode_initiator",
    "disappearing_mode_trigger",
    "group_subject",
    "parent_group_jid",
    "raw",
)


@dataclass(frozen=True, slots=True)
class WaSendContextResolveInput:
    """Inputs for :func:`resolve_send_context_info`."""

    content_level: WaSendContextInfo | None = None
    options_level: WaSendContextInfo | None = None
    quote: WaQuoteRef | Mapping[str, Any] | None = None
    forward: bool | Mapping[str, Any] | None = None
    mentions: tuple[str, ...] | None = None
    target_jid: str | None = None
    me_lid: str | None = None


def resolve_send_context_info(
    input: WaSendContextResolveInput,
) -> WaSendContextInfo | None:
    """Merge content/options/quote/forward/mentions into one context (or ``None``)."""
    merged: dict[str, Any] = {}
    for level in (input.content_level, input.options_level):
        if level is not None:
            for name in _CONTEXT_INFO_FIELDS:
                value = getattr(level, name)
                if value is not None:
                    merged[name] = value

    if input.quote is not None:
        quoted_id, explicit, quoted_remote, quoted_from_me, quoted_message = (
            _read_quote(input.quote)
        )
        if quoted_id is not None:
            merged["quoted_message_id"] = quoted_id
        dm_fallback: str | None = None
        if (
            explicit is None
            and quoted_remote is not None
            and not is_group_or_broadcast_jid(quoted_remote)
        ):
            if quoted_from_me:
                dm_fallback = input.me_lid
            else:
                dm_fallback = quoted_remote
        if explicit is not None or dm_fallback is not None:
            merged["quoted_participant"] = (
                explicit if explicit is not None else dm_fallback
            )
        if quoted_remote is not None:
            cross_chat = input.target_jid is None or not _is_same_chat_jid(
                quoted_remote, input.target_jid
            )
            if cross_chat:
                merged["quoted_remote_jid"] = quoted_remote
            else:
                merged.pop("quoted_remote_jid", None)
        if quoted_message is not None:
            merged["quoted_message"] = quoted_message

    if input.forward:
        explicit_score = (
            input.forward.get("score") if isinstance(input.forward, Mapping) else None
        )
        base = merged.get("forwarding_score", 0)
        merged["is_forwarded"] = True
        merged["forwarding_score"] = (
            explicit_score
            if explicit_score is not None
            else (base + 1 if base > 0 else 1)
        )

    if input.mentions:
        merged["mentioned_jids"] = tuple(input.mentions)

    if not merged:
        return None
    return WaSendContextInfo(**merged)


def _read_quote(
    quote: WaQuoteRef | Mapping[str, Any],
) -> tuple[Any, Any, Any, Any, Any]:
    if isinstance(quote, Mapping):
        key = quote.get("key")
        if isinstance(key, Mapping):
            nested = quote.get("message", key.get("message"))
            return (
                quote.get("id", key.get("id")),
                quote.get("participant", key.get("participant")),
                quote.get(
                    "remoteJid",
                    quote.get(
                        "remote_jid", key.get("remoteJid", key.get("remote_jid"))
                    ),
                ),
                quote.get(
                    "fromMe",
                    quote.get("from_me", key.get("fromMe", key.get("from_me"))),
                ),
                nested,
            )
        return (
            quote.get("id"),
            quote.get("participant"),
            quote.get("remoteJid", quote.get("remote_jid")),
            quote.get("fromMe", quote.get("from_me")),
            quote.get("message", quote.get("quoted_message")),
        )
    inner = getattr(quote, "key", None)
    if inner is not None and not isinstance(inner, Mapping):
        return (
            getattr(quote, "id", None) or getattr(inner, "id", None),
            getattr(quote, "participant", None) or getattr(inner, "participant", None),
            getattr(quote, "remote_jid", None) or getattr(inner, "remote_jid", None),
            getattr(quote, "from_me", None)
            if getattr(quote, "from_me", None) is not None
            else getattr(inner, "from_me", None),
            getattr(quote, "message", None),
        )
    return (quote.id, quote.participant, quote.remote_jid, quote.from_me, quote.message)


def _is_same_chat_jid(left: str, right: str) -> bool:
    return to_user_jid(left) == to_user_jid(right)
