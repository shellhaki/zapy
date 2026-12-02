"""Outgoing message builders (mirrors ``src/client/messaging/messages.ts``).

Non-media content (text, reaction, revoke, pin, keep, poll, event and the
addon-crypto kinds poll-vote/event-response) is fully ported. Media sends
(image/video/ptv/audio/document/sticker/sticker-pack), media-conn fetching and
uploads ride ``zapy._media`` / ``zapy._client`` siblings that have not landed
yet and raise :class:`NotImplementedError` until they do.

TEMPORARY (sibling layers not yet ported): :func:`create_use_case_secret`,
:func:`build_addon_additional_data` and
``WA_USE_CASE_SECRET_MODIFICATION_TYPES`` are verbatim ports of
``src/message/crypto/use-case-secret.ts`` / ``addon-crypto.ts``;
:func:`build_extended_text_with_preview` is a verbatim port of
``src/message/addons/link-preview/builder.ts``. They move to
``zapy._message.crypto`` / ``zapy._message.addons`` once those land.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import aes_gcm_encrypt, sha256
from zapy._crypto.core.random import random_bytes
from zapy._infra.log import Logger
from zapy._message.encode.content import (
    MessageDict,
    is_send_event_message,
    is_send_event_response_message,
    is_send_keep_message,
    is_send_media_message,
    is_send_pin_message,
    is_send_poll_message,
    is_send_poll_vote_message,
    is_send_reaction_message,
    is_send_revoke_message,
    is_send_text_message,
    is_send_typed_message,
    resolve_message_target,
)
from zapy._message.messaging import (
    ServerClock,
    is_broadcast_jid,
    is_group_jid,
    to_user_jid,
)
from zapy._message.messaging.link_preview import ResolvedLinkPreviewResult
from zapy._proto import WAProto_pb2
from zapy._transport.types import BinaryNode
from zapy._util.primitives import to_error

# Verbatim ``src/message/crypto/use-case-secret.ts``.
WA_MESSAGE_SECRET_BYTES: int = 32

# Verbatim ``src/message/crypto/use-case-secret.ts``.
WA_USE_CASE_SECRET_MODIFICATION_TYPES: dict[str, str] = {
    "POLL_VOTE": "Poll Vote",
    "ENC_REACTION": "Enc Reaction",
    "ENC_COMMENT": "Enc Comment",
    "REPORT_TOKEN": "Report Token",
    "EVENT_RESPONSE": "Event Response",
    "EVENT_EDIT_ENCRYPTED": "Event Edit",
    "MESSAGE_EDIT": "Message Edit",
    "POLL_EDIT_ENCRYPTED": "Poll Edit",
    "POLL_ADD_OPTION": "Poll Add Option",
}

# wa-web default pin expiry preset (24h); receivers drop pins without one.
WA_PIN_DEFAULT_DURATION_SECS: int = 86_400


def assert_message_secret(
    message_secret: bytes | bytearray, context: str = "message secret"
) -> bytes:
    """Validate a 32-byte message secret, mirroring ``assertMessageSecret``."""
    secret = bytes(message_secret)
    if len(secret) != WA_MESSAGE_SECRET_BYTES:
        raise ValueError(
            f"{context} must be {WA_MESSAGE_SECRET_BYTES} bytes (got {len(secret)})"
        )
    return secret


def create_use_case_secret(
    *,
    message_secret: bytes | bytearray,
    stanza_id: str,
    parent_msg_original_sender: str,
    modification_sender: str,
    modification_type: str,
) -> bytes:
    """Derive a per-use-case secret (poll vote, reaction, edit, ...) via HKDF."""
    if not stanza_id.strip():
        raise ValueError("stanza id must be a non-empty string")
    if not parent_msg_original_sender.strip():
        raise ValueError("parent message original sender must be a non-empty string")
    if not modification_sender.strip():
        raise ValueError("modification sender must be a non-empty string")
    secret_info = (
        stanza_id + parent_msg_original_sender + modification_sender + modification_type
    ).encode("utf-8")
    return hkdf(
        assert_message_secret(message_secret),
        None,
        secret_info,
        WA_MESSAGE_SECRET_BYTES,
    )


def should_use_addon_additional_data(modification_type: str) -> bool:
    """Whether an addon kind binds ``additionalData`` (vote and event-response)."""
    return modification_type in (
        WA_USE_CASE_SECRET_MODIFICATION_TYPES["POLL_VOTE"],
        WA_USE_CASE_SECRET_MODIFICATION_TYPES["EVENT_RESPONSE"],
    )


def build_addon_additional_data(stanza_id: str, add_on_sender_jid: str) -> bytes:
    """Build canonical AES-GCM ``additionalData`` (stanza id + NUL + sender)."""
    if not stanza_id.strip():
        raise ValueError("stanza id must be a non-empty string")
    if not add_on_sender_jid.strip():
        raise ValueError("addon sender jid must be a non-empty string")
    return f"{stanza_id}\x00{add_on_sender_jid}".encode("utf-8")


def build_extended_text_with_preview(
    text: str,
    resolved: Mapping[str, Any],
    thumbnail_fields: Mapping[str, Any],
) -> MessageDict:
    """Merge fetched preview fields into an ``extendedTextMessage`` (verbatim)."""
    extended: dict[str, Any] = {
        "text": text,
        "matchedText": resolved.get("matchedText"),
        "previewType": resolved.get("previewType"),
    }
    if resolved.get("title") is not None:
        extended["title"] = resolved.get("title")
    if resolved.get("description") is not None:
        extended["description"] = resolved.get("description")
    for key in (
        "jpegThumbnail",
        "thumbnailDirectPath",
        "thumbnailSha256",
        "thumbnailEncSha256",
        "mediaKey",
        "mediaKeyTimestamp",
        "thumbnailWidth",
        "thumbnailHeight",
    ):
        if thumbnail_fields.get(key) is not None:
            extended[key] = thumbnail_fields.get(key)
    return {"extendedTextMessage": extended}


@dataclass(frozen=True, slots=True)
class WaBuildMessageContext:
    """Recipient plus the addon-crypto send context for one message build."""

    to: str = ""
    outgoing_stanza_id: str | None = None
    me_jid: str | None = None


@dataclass(frozen=True, slots=True)
class WaMessageBuildResult:
    """Built proto message plus the media-upload receipt, when applicable."""

    message: MessageDict = field(default_factory=dict)
    upload: MessageDict | None = None


@dataclass(frozen=True, slots=True)
class WaMediaMessageOptions:
    """Hooks the media send path needs (transfer/media-conn are ``Any``)."""

    logger: Logger
    media_transfer: Any = None
    iq_timeout_ms: float | None = None
    query_with_context: Callable[..., Awaitable[BinaryNode]] | None = None
    get_media_conn_cache: Callable[[], Any] | None = None
    set_media_conn_cache: Callable[[Any], None] | None = None
    server_clock: ServerClock | None = None
    media: Any = None
    link_preview_resolver: (
        Callable[[MessageDict], Awaitable[ResolvedLinkPreviewResult | None]] | None
    ) = None


_CTX_FIELD_DISPLAY_NAMES: dict[str, str] = {
    "outgoing_stanza_id": "outgoingStanzaId",
    "me_jid": "meJid",
}


def _require_ctx_field(ctx: WaBuildMessageContext | None, attr: str, kind: str) -> str:
    value = getattr(ctx, attr, None) if ctx is not None else None
    if not isinstance(value, str) or len(value) == 0:
        display = _CTX_FIELD_DISPLAY_NAMES.get(attr, attr)
        raise ValueError(f"{kind} message requires {display} in build context")
    return value


def _build_message_key(
    remote_jid: str, from_me: bool, id: str, participant: str | None = None
) -> MessageDict:
    key: MessageDict = {"remoteJid": remote_jid, "fromMe": from_me, "id": id}
    if participant is not None:
        key["participant"] = participant
    return key


def _target_message_key(remote_jid: str, key: MessageDict) -> MessageDict:
    in_group = is_group_jid(remote_jid) or is_broadcast_jid(remote_jid)
    return _build_message_key(
        remote_jid,
        bool(key.get("fromMe", False)),
        str(key.get("id", "")),
        key.get("participant") if in_group else None,
    )


def _build_reaction_message(
    content: MessageDict, server_clock: ServerClock, ctx: WaBuildMessageContext | None
) -> MessageDict:
    to = _require_ctx_field(ctx, "to", "reaction")
    sender_ms = content.get("senderTimestampMs")
    return {
        "reactionMessage": {
            "key": _target_message_key(to, resolve_message_target(content["target"])),
            "text": content.get("emoji"),
            "senderTimestampMs": int(sender_ms)
            if sender_ms is not None
            else server_clock.now_ms(),
        }
    }


def _build_revoke_message(
    content: MessageDict, ctx: WaBuildMessageContext | None
) -> MessageDict:
    to = _require_ctx_field(ctx, "to", "revoke")
    return {
        "protocolMessage": {
            "type": WAProto_pb2.Message.ProtocolMessage.Type.Value("REVOKE"),
            "key": _target_message_key(to, resolve_message_target(content["target"])),
        }
    }


def _build_pin_message(
    content: MessageDict, server_clock: ServerClock, ctx: WaBuildMessageContext | None
) -> MessageDict:
    to = _require_ctx_field(ctx, "to", str(content.get("type", "pin")))
    is_pin = content.get("type") == "pin"
    sender_ms = content.get("senderTimestampMs")
    pin_type = WAProto_pb2.Message.PinInChatMessage.Type.Value(
        "PIN_FOR_ALL" if is_pin else "UNPIN_FOR_ALL"
    )
    duration = content.get("durationSecs")
    return {
        "pinInChatMessage": {
            "key": _target_message_key(to, resolve_message_target(content["target"])),
            "type": pin_type,
            "senderTimestampMs": int(sender_ms)
            if sender_ms is not None
            else server_clock.now_ms(),
        },
        "messageContextInfo": {
            "messageAddOnDurationInSecs": int(duration)
            if is_pin and duration is not None
            else (WA_PIN_DEFAULT_DURATION_SECS if is_pin else 0)
        },
    }


def _build_keep_message(
    content: MessageDict, server_clock: ServerClock, ctx: WaBuildMessageContext | None
) -> MessageDict:
    to = _require_ctx_field(ctx, "to", str(content.get("type", "keep")))
    timestamp_ms = content.get("timestampMs")
    keep_type = WAProto_pb2.KeepType.Value(
        "KEEP_FOR_ALL" if content.get("type") == "keep" else "UNDO_KEEP_FOR_ALL"
    )
    return {
        "keepInChatMessage": {
            "key": _target_message_key(to, resolve_message_target(content["target"])),
            "keepType": keep_type,
            "timestampMs": int(timestamp_ms)
            if timestamp_ms is not None
            else server_clock.now_ms(),
        }
    }


def _build_poll_creation_message(content: MessageDict) -> MessageDict:
    options = content.get("options", [])
    if len(options) == 0:
        raise ValueError("poll message requires at least one option")
    proto_options = [
        {"optionName": opt if isinstance(opt, str) else opt.get("name")}
        for opt in options
    ]
    selectable_count = content.get("selectableCount", 1)
    allow_add_option = content.get("allowAddOption") is True
    hide_participant_name = content.get("hideParticipantName") is True
    poll_body: MessageDict = {
        "name": content.get("name"),
        "options": proto_options,
        "selectableOptionsCount": selectable_count,
    }
    if allow_add_option:
        poll_body["allowAddOption"] = True
    if hide_participant_name:
        poll_body["hideParticipantName"] = True
    if allow_add_option or hide_participant_name:
        return {"pollCreationMessageV6": poll_body}
    if selectable_count == 1:
        return {"pollCreationMessageV3": poll_body}
    return {"pollCreationMessage": poll_body}


def _build_event_message(content: MessageDict) -> MessageDict:
    event_message: MessageDict = {
        "name": content.get("name"),
        "startTime": content.get("startTime"),
        "isCanceled": content.get("isCanceled")
        if content.get("isCanceled") is not None
        else False,
    }
    if content.get("description") is not None:
        event_message["description"] = content.get("description")
    if content.get("endTime") is not None:
        event_message["endTime"] = content.get("endTime")
    if content.get("joinLink") is not None:
        event_message["joinLink"] = content.get("joinLink")
    if content.get("extraGuestsAllowed") is not None:
        event_message["extraGuestsAllowed"] = content.get("extraGuestsAllowed")
    if content.get("isScheduleCall") is not None:
        event_message["isScheduleCall"] = content.get("isScheduleCall")
    if content.get("hasReminder") is not None:
        event_message["hasReminder"] = content.get("hasReminder")
    if content.get("reminderOffsetSec") is not None:
        event_message["reminderOffsetSec"] = content.get("reminderOffsetSec")
    location = content.get("location")
    if location is not None:
        location_message: MessageDict = {
            "degreesLatitude": location.get("latitude"),
            "degreesLongitude": location.get("longitude"),
        }
        if location.get("name") is not None:
            location_message["name"] = location.get("name")
        if location.get("address") is not None:
            location_message["address"] = location.get("address")
        event_message["location"] = location_message
    return {"eventMessage": event_message}


_EVENT_RESPONSE_ENUM: dict[str, int] = {
    "going": WAProto_pb2.Message.EventResponseMessage.EventResponseType.Value("GOING"),
    "not_going": WAProto_pb2.Message.EventResponseMessage.EventResponseType.Value(
        "NOT_GOING"
    ),
    "maybe": WAProto_pb2.Message.EventResponseMessage.EventResponseType.Value("MAYBE"),
}


def _encrypt_addon_for_outgoing(
    *,
    message_secret: bytes,
    parent_stanza_id: str,
    parent_msg_original_sender: str,
    modification_sender: str,
    modification_type: str,
    payload: bytes,
) -> dict[str, bytes]:
    secret = create_use_case_secret(
        message_secret=message_secret,
        stanza_id=parent_stanza_id,
        parent_msg_original_sender=parent_msg_original_sender,
        modification_sender=modification_sender,
        modification_type=modification_type,
    )
    iv = random_bytes(12)
    additional_data = (
        build_addon_additional_data(parent_stanza_id, modification_sender)
        if should_use_addon_additional_data(modification_type)
        else None
    )
    enc_payload = aes_gcm_encrypt(
        secret, iv, payload, additional_data if additional_data is not None else b""
    )
    return {"encPayload": enc_payload, "encIv": iv}


def _build_poll_vote_message(
    content: MessageDict, server_clock: ServerClock, ctx: WaBuildMessageContext | None
) -> MessageDict:
    to = _require_ctx_field(ctx, "to", "poll-vote")
    _require_ctx_field(ctx, "outgoing_stanza_id", "poll-vote")
    me_jid = _require_ctx_field(ctx, "me_jid", "poll-vote")
    poll = content.get("poll", {})
    selected = content.get("selectedOptionNames", [])
    if len(selected) == 0:
        raise ValueError("poll-vote requires at least one selected option")
    selected_options = [sha256(str(name).encode("utf-8")) for name in selected]
    vote_proto = WAProto_pb2.Message.PollVoteMessage()
    vote_proto.selectedOptions.extend(selected_options)
    payload = vote_proto.SerializeToString()
    encrypted = _encrypt_addon_for_outgoing(
        message_secret=bytes(poll.get("messageSecret", b"")),
        parent_stanza_id=str(poll.get("id", "")),
        parent_msg_original_sender=to_user_jid(str(poll.get("authorJid", ""))),
        modification_sender=to_user_jid(me_jid),
        modification_type=WA_USE_CASE_SECRET_MODIFICATION_TYPES["POLL_VOTE"],
        payload=payload,
    )
    sender_ms = content.get("senderTimestampMs")
    return {
        "pollUpdateMessage": {
            "pollCreationMessageKey": _build_message_key(
                to,
                bool(poll.get("fromMe", False)),
                str(poll.get("id", "")),
                poll.get("participant"),
            ),
            "vote": {
                "encPayload": encrypted["encPayload"],
                "encIv": encrypted["encIv"],
            },
            "senderTimestampMs": int(sender_ms)
            if sender_ms is not None
            else server_clock.now_ms(),
        }
    }


def _build_event_response_message(
    content: MessageDict, server_clock: ServerClock, ctx: WaBuildMessageContext | None
) -> MessageDict:
    to = _require_ctx_field(ctx, "to", "event-response")
    _require_ctx_field(ctx, "outgoing_stanza_id", "event-response")
    me_jid = _require_ctx_field(ctx, "me_jid", "event-response")
    event = content.get("event", {})
    response = content.get("response")
    if response not in _EVENT_RESPONSE_ENUM:
        raise ValueError(f"unknown event response: {response!r}")
    response_proto = WAProto_pb2.Message.EventResponseMessage()
    response_proto.response = _EVENT_RESPONSE_ENUM[response]
    timestamp_ms = content.get("timestampMs")
    response_proto.timestampMs = (
        int(timestamp_ms) if timestamp_ms is not None else server_clock.now_ms()
    )
    if content.get("extraGuestCount") is not None:
        response_proto.extraGuestCount = int(content["extraGuestCount"])
    payload = response_proto.SerializeToString()
    encrypted = _encrypt_addon_for_outgoing(
        message_secret=bytes(event.get("messageSecret", b"")),
        parent_stanza_id=str(event.get("id", "")),
        parent_msg_original_sender=to_user_jid(str(event.get("authorJid", ""))),
        modification_sender=to_user_jid(me_jid),
        modification_type=WA_USE_CASE_SECRET_MODIFICATION_TYPES["EVENT_RESPONSE"],
        payload=payload,
    )
    return {
        "encEventResponseMessage": {
            "eventCreationMessageKey": _build_message_key(
                to,
                bool(event.get("fromMe", False)),
                str(event.get("id", "")),
                event.get("participant"),
            ),
            "encPayload": encrypted["encPayload"],
            "encIv": encrypted["encIv"],
        }
    }


def _with_message_context_info(
    built: WaMessageBuildResult,
    message_context_info: Mapping[str, Any] | None,
) -> WaMessageBuildResult:
    if not message_context_info:
        return built
    merged: dict[str, Any] = {
        **dict(message_context_info),
        **built.message.get("messageContextInfo", {}),
    }
    return WaMessageBuildResult(
        message={**built.message, "messageContextInfo": merged},
        upload=built.upload,
    )


async def _build_text_message_content(
    options: WaMediaMessageOptions, content: MessageDict
) -> MessageDict:
    resolver = options.link_preview_resolver
    if resolver is not None:
        try:
            preview = await resolver(content)
            if preview is not None:
                resolved = preview.resolved
                return build_extended_text_with_preview(
                    str(content.get("text", "")),
                    {
                        "matchedText": resolved.matched_text,
                        "title": resolved.title,
                        "description": resolved.description,
                        "previewType": resolved.preview_type,
                    },
                    preview.thumbnail_fields,
                )
        except Exception as error:  # noqa: BLE001 - preview failure sends plain text
            converted = to_error(error)
            options.logger.warn(
                "link preview resolver failed, sending plain text",
                {"message": converted.args[0] if converted.args else str(converted)},
            )
    return {"extendedTextMessage": {"text": content.get("text")}}


async def build_media_message_content(
    options: WaMediaMessageOptions,
    content: str | MessageDict,
    ctx: WaBuildMessageContext | None = None,
) -> WaMessageBuildResult:
    """Build the proto message for one outgoing send (media raises ``NI``)."""
    if isinstance(content, str):
        return WaMessageBuildResult(message={"conversation": content})
    if is_send_typed_message(content):
        if options.server_clock is None:
            raise ValueError("message build requires a server clock")
        server_clock = options.server_clock
        if is_send_text_message(content):
            built_text = await _build_text_message_content(options, content)
            return _with_message_context_info(
                WaMessageBuildResult(message=built_text),
                content.get("messageContextInfo"),
            )
        if is_send_reaction_message(content):
            built = _build_reaction_message(content, server_clock, ctx)
        elif is_send_revoke_message(content):
            built = _build_revoke_message(content, ctx)
        elif is_send_pin_message(content):
            built = _build_pin_message(content, server_clock, ctx)
        elif is_send_keep_message(content):
            built = _build_keep_message(content, server_clock, ctx)
        elif is_send_poll_message(content):
            built = _build_poll_creation_message(content)
        elif is_send_event_message(content):
            built = _build_event_message(content)
        elif is_send_poll_vote_message(content):
            built = _build_poll_vote_message(content, server_clock, ctx)
        elif is_send_event_response_message(content):
            built = _build_event_response_message(content, server_clock, ctx)
        elif is_send_media_message(content):
            raise NotImplementedError(
                "zapy._message.messaging.messages: not ported yet, "
                "see PORTING_STATUS.md"
            )
        else:  # pragma: no cover - `is_send_typed_message` covers every kind
            raise ValueError("invalid message content")
        return _with_message_context_info(
            WaMessageBuildResult(message=built), content.get("messageContextInfo")
        )
    if not isinstance(content, dict):
        raise ValueError("invalid message content")
    return WaMessageBuildResult(message=content)


async def get_media_conn(
    options: WaMediaMessageOptions, force_refresh: bool = False
) -> Any:
    """Fetch (and cache) the media connection; unported media path."""
    raise NotImplementedError(
        "zapy._message.messaging.messages: not ported yet, see PORTING_STATUS.md"
    )


async def upload_media(options: WaMediaMessageOptions, media_input: Any) -> Any:
    """Encrypt and upload a media payload; unported media path."""
    raise NotImplementedError(
        "zapy._message.messaging.messages: not ported yet, see PORTING_STATUS.md"
    )


__all__ = [
    "WA_MESSAGE_SECRET_BYTES",
    "WA_PIN_DEFAULT_DURATION_SECS",
    "WA_USE_CASE_SECRET_MODIFICATION_TYPES",
    "WaBuildMessageContext",
    "WaMediaMessageOptions",
    "WaMessageBuildResult",
    "assert_message_secret",
    "build_addon_additional_data",
    "build_extended_text_with_preview",
    "build_media_message_content",
    "create_use_case_secret",
    "get_media_conn",
    "should_use_addon_additional_data",
    "upload_media",
]
