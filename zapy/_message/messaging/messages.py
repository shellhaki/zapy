"""Outgoing message builders (mirrors ``src/client/messaging/messages.ts``).

Media sends (image/video/ptv/audio/document/sticker/sticker-pack) encrypt
through :mod:`zapy._media` and the processor/upload helpers in
:mod:`zapy._client.media` (imported lazily: that module pulls the client
package, which in turn imports this one).

TEMPORARY (sibling layers not yet ported): :func:`create_use_case_secret`,
:func:`build_addon_additional_data` and
``WA_USE_CASE_SECRET_MODIFICATION_TYPES`` are verbatim ports of
``src/message/crypto/use-case-secret.ts`` / ``addon-crypto.ts``;
:func:`build_extended_text_with_preview` is a verbatim implementation of
``src/message/addons/link-preview/builder.ts``. They move to
``zapy._message.crypto`` / ``zapy._message.addons`` once those land.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, BinaryIO

from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import aes_gcm_encrypt, sha256
from zapy._crypto.core.random import random_bytes
from zapy._infra.log import Logger
from zapy._media.constants import MEDIA_CONN_CACHE_GRACE_MS, MEDIA_UPLOAD_PATHS
from zapy._media.crypto.crypto import WaMediaCrypto
from zapy._media.sticker.pack import (
    StickerPackZipEntry as MediaStickerPackZipEntry,
)
from zapy._media.sticker.pack import (
    create_sticker_pack_zip_stream,
)
from zapy._media.transfer.conn import parse_media_conn_response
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
from zapy._message.kinds.sticker_pack import (
    to_sticker_pack_proto_stickers,
    to_sticker_pack_zip_entries,
    validate_sticker_pack_input,
)
from zapy._message.messaging import (
    ServerClock,
    is_broadcast_jid,
    is_group_jid,
    to_user_jid,
)
from zapy._message.messaging.link_preview import ResolvedLinkPreviewResult
from zapy._message.types import (
    WaMessageUploadInfo,
    WaSendStickerPackMessage,
    WaSendStickerPackStickerInput,
    WaSendStickerPackTrayIcon,
)
from zapy._proto import WAProto_pb2
from zapy._protocol.defaults import IQ_TIMEOUT_MS
from zapy._transport.node.builders.media import build_media_conn_iq
from zapy._transport.types import BinaryNode
from zapy._util.bytes import bytes_to_base64
from zapy._util.primitives import to_error


def _client_media() -> Any:
    """Lazily load :mod:`zapy._client.media` (breaks the client import cycle)."""
    from zapy._client import media as client_media

    return client_media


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
    upload: WaMessageUploadInfo | MessageDict | None = None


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
            built_media = await _build_media_message(options, content, ctx)
            return _with_message_context_info(
                built_media,
                content.get("messageContextInfo", content.get("message_context_info")),
            )
        else:  # pragma: no cover - `is_send_typed_message` covers every kind
            raise ValueError("invalid message content")
        return _with_message_context_info(
            WaMessageBuildResult(message=built), content.get("messageContextInfo")
        )
    if not isinstance(content, dict):
        raise ValueError("invalid message content")
    return WaMessageBuildResult(message=content)


_VOICE_NOTE_MIMETYPE: str = "audio/ogg; codecs=opus"

# Upload types that carry a streaming sidecar (mirrors ``needsSidecar``).
_SIDECAR_UPLOAD_TYPES: frozenset[str] = frozenset({"video", "ptv", "audio"})


@dataclass(frozen=True, slots=True)
class UploadResult:
    """CDN location, media key, hashes, and optional sidecars (mirrors TS)."""

    url: str = ""
    direct_path: str = ""
    media_key: bytes = b""
    file_sha256: bytes = b""
    file_enc_sha256: bytes = b""
    file_length: int = 0
    metadata_url: str | None = None
    streaming_sidecar: bytes | None = None
    first_frame_sidecar: bytes | None = None
    first_frame_length: int | None = None


def _media_field(content: MessageDict, camel: str, snake: str) -> Any:
    """Read a send-content field in either the wire (camelCase) or typed shape."""
    value = content.get(camel)
    if value is not None:
        return value
    return content.get(snake)


def _read_input(media_input: Any, name: str, default: Any = None) -> Any:
    if isinstance(media_input, Mapping):
        return media_input.get(name, default)
    return getattr(media_input, name, default)


def _now_ms(options: WaMediaMessageOptions) -> int:
    clock = options.server_clock
    if clock is not None:
        now = clock.now_ms()
        if isinstance(now, (int, float)):
            return int(now)
    return int(time.time() * 1_000)


def _now_seconds(options: WaMediaMessageOptions) -> int:
    clock = options.server_clock
    if clock is not None:
        now = clock.now_seconds()
        if isinstance(now, (int, float)):
            return int(now)
    return int(time.time())


def _conn_expiry(media_conn: Any) -> int | None:
    if isinstance(media_conn, Mapping):
        expiry = media_conn.get("expiresAtMs", media_conn.get("expires_at_ms"))
    else:
        expiry = getattr(media_conn, "expires_at_ms", None)
        if expiry is None:
            expiry = getattr(media_conn, "expiresAtMs", None)
    return int(expiry) if isinstance(expiry, (int, float)) else None


def _conn_auth(media_conn: Any) -> str:
    if isinstance(media_conn, Mapping):
        auth = media_conn.get("auth", "")
    else:
        auth = getattr(media_conn, "auth", "")
    return str(auth) if isinstance(auth, str) else ""


async def get_media_conn(
    options: WaMediaMessageOptions, force_refresh: bool = False
) -> Any:
    """Fetch (and cache) the media connection (mirrors ``getMediaConn``)."""
    getter = options.get_media_conn_cache
    cached = getter() if getter is not None else None
    if not force_refresh and cached is not None:
        expiry = _conn_expiry(cached)
        if expiry is not None and _now_ms(options) + MEDIA_CONN_CACHE_GRACE_MS < expiry:
            return cached

    query = options.query_with_context
    if query is None:
        raise ValueError("media conn fetch requires a query context")
    timeout = options.iq_timeout_ms
    response = await query(
        "media_conn.fetch",
        build_media_conn_iq(),
        timeout if timeout is not None else IQ_TIMEOUT_MS,
    )
    media_conn = parse_media_conn_response(response, _now_ms(options))
    setter = options.set_media_conn_cache
    if setter is not None:
        setter(media_conn)
    return media_conn


def _resolve_upload_path(upload_type: str) -> str:
    upload_path = MEDIA_UPLOAD_PATHS.get(upload_type)
    if not upload_path:
        raise ValueError(f"unknown media upload type: {upload_type}")
    return upload_path


def _parse_upload_response(body: bytes, status: int) -> dict[str, Any]:
    client_media = _client_media()
    client_media.assert_media_upload_status(status, "media upload")
    parsed = client_media.parse_media_upload_json_body(body, "media upload")
    if (
        not isinstance(parsed, Mapping)
        or not parsed.get("url")
        or not parsed.get("direct_path")
    ):
        raise ValueError("media upload response missing url/direct_path")
    result: dict[str, Any] = {
        "url": parsed["url"],
        "directPath": parsed["direct_path"],
    }
    if parsed.get("metadata_url"):
        result["metadataUrl"] = parsed["metadata_url"]
    return result


async def _upload_media_bytes(
    options: WaMediaMessageOptions,
    media_key: bytes,
    media_bytes: bytes,
    crypto_type: str,
    upload_path: str,
    content_type: str | None,
    sidecar: bool,
    first_frame_length: int | None,
    timeout_ms: float | None,
    signal: Any,
    log_label: str | None,
) -> UploadResult:
    encrypted, media_conn = await asyncio.gather(
        asyncio.to_thread(
            WaMediaCrypto.encrypt_bytes,
            crypto_type,
            media_key,
            media_bytes,
            sidecar,
            first_frame_length,
        ),
        get_media_conn(options),
    )
    client_media = _client_media()
    host = client_media.select_media_upload_host(media_conn)
    upload_url = client_media.build_media_upload_url(
        host, upload_path, _conn_auth(media_conn), encrypted.file_enc_sha256
    )
    options.logger.debug(
        log_label or "sending media upload request",
        {"cryptoType": crypto_type, "host": host, "size": len(media_bytes)},
    )
    transfer = options.media_transfer
    if transfer is None:
        raise ValueError("media upload requires media_transfer")
    upload_response = await transfer.upload_stream(
        url=upload_url,
        method="POST",
        body=encrypted.ciphertext_hmac,
        content_length=len(encrypted.ciphertext_hmac),
        content_type=content_type,
        timeout_ms=timeout_ms,
        signal=signal,
    )
    response_body = await transfer.read_response_bytes(upload_response)
    parsed = _parse_upload_response(bytes(response_body), int(upload_response.status))
    return UploadResult(
        url=str(parsed["url"]),
        direct_path=str(parsed["directPath"]),
        media_key=media_key,
        file_sha256=bytes(encrypted.file_sha256),
        file_enc_sha256=bytes(encrypted.file_enc_sha256),
        file_length=len(media_bytes),
        metadata_url=parsed.get("metadataUrl"),
        streaming_sidecar=encrypted.streaming_sidecar,
        first_frame_sidecar=encrypted.first_frame_sidecar,
        first_frame_length=first_frame_length,
    )


async def _upload_media_stream(
    options: WaMediaMessageOptions,
    media_key: bytes,
    plaintext: BinaryIO,
    crypto_type: str,
    upload_path: str,
    content_type: str | None,
    sidecar: bool,
    first_frame_length: int | None,
    timeout_ms: float | None,
    signal: Any,
    log_label: str | None,
) -> UploadResult:
    encrypted = await WaMediaCrypto.encrypt_to_file(
        crypto_type,
        media_key,
        plaintext,
        sidecar=sidecar,
        first_frame_length=first_frame_length,
    )
    read_handle: BinaryIO | None = None
    try:
        media_conn = await get_media_conn(options)
        client_media = _client_media()
        host = client_media.select_media_upload_host(media_conn)
        upload_url = client_media.build_media_upload_url(
            host, upload_path, _conn_auth(media_conn), encrypted.file_enc_sha256
        )
        options.logger.debug(
            log_label or "sending media stream upload request",
            {
                "cryptoType": crypto_type,
                "host": host,
                "plaintextLength": encrypted.plaintext_length,
                "encryptedSize": encrypted.file_size,
            },
        )
        transfer = options.media_transfer
        if transfer is None:
            raise ValueError("media upload requires media_transfer")

        def _open() -> BinaryIO:
            return open(encrypted.file_path, "rb")

        read_handle = await asyncio.to_thread(_open)
        upload_response = await transfer.upload_stream(
            url=upload_url,
            method="POST",
            body=read_handle,
            content_length=encrypted.file_size,
            content_type=content_type,
            timeout_ms=timeout_ms,
            signal=signal,
        )
        response_body = await transfer.read_response_bytes(upload_response)
        parsed = _parse_upload_response(
            bytes(response_body), int(upload_response.status)
        )
        return UploadResult(
            url=str(parsed["url"]),
            direct_path=str(parsed["directPath"]),
            media_key=media_key,
            file_sha256=bytes(encrypted.file_sha256),
            file_enc_sha256=bytes(encrypted.file_enc_sha256),
            file_length=encrypted.plaintext_length,
            metadata_url=parsed.get("metadataUrl"),
            streaming_sidecar=encrypted.streaming_sidecar,
            first_frame_sidecar=encrypted.first_frame_sidecar,
            first_frame_length=first_frame_length,
        )
    finally:
        if read_handle is not None:
            await asyncio.to_thread(read_handle.close)
        await WaMediaCrypto.cleanup_encrypted_file(encrypted.file_path)


async def upload_media(
    options: WaMediaMessageOptions, media_input: Any
) -> UploadResult:
    """Encrypt and upload a media payload (mirrors ``uploadMedia``).

    ``media_input`` is the coordinator ``WaMediaUploadInput`` (or its dict
    shape): ``source`` bytes/stream, resolved ``crypto_type``/``upload_path``,
    and the sidecar/first-frame decisions already made.
    """
    source = _read_input(media_input, "source")
    crypto_type = str(_read_input(media_input, "crypto_type", "") or "")
    upload_path = str(_read_input(media_input, "upload_path", "") or "")
    content_type = _read_input(media_input, "content_type")
    media_key = _read_input(media_input, "media_key")
    key = (
        bytes(media_key)
        if media_key is not None
        else WaMediaCrypto.generate_media_key()
    )
    sidecar = _read_input(media_input, "sidecar")
    if sidecar is None:
        sidecar = crypto_type in _SIDECAR_UPLOAD_TYPES
    first_frame_length = _read_input(media_input, "first_frame_length")
    timeout_ms = _read_input(media_input, "timeout_ms")
    signal = _read_input(media_input, "signal")
    log_label = _read_input(media_input, "log_label")
    if not upload_path:
        raise ValueError(f"unknown media upload type: {crypto_type}")

    if isinstance(source, (bytes, bytearray)):
        return await _upload_media_bytes(
            options,
            key,
            bytes(source),
            crypto_type,
            upload_path,
            content_type,
            bool(sidecar),
            first_frame_length,
            timeout_ms,
            signal,
            log_label,
        )
    if isinstance(source, str):
        client_media = _client_media()
        await client_media.assert_readable_file(source)
        handle = open(source, "rb")
        try:
            return await _upload_media_stream(
                options,
                key,
                handle,
                crypto_type,
                upload_path,
                content_type,
                bool(sidecar),
                first_frame_length,
                timeout_ms,
                signal,
                log_label,
            )
        finally:
            await asyncio.to_thread(handle.close)
    if callable(getattr(source, "read", None)):
        return await _upload_media_stream(
            options,
            key,
            source,
            crypto_type,
            upload_path,
            content_type,
            bool(sidecar),
            first_frame_length,
            timeout_ms,
            signal,
            log_label,
        )
    raise ValueError("media upload received unsupported source type")


def _resolve_upload_type(content: MessageDict) -> str:
    content_type = str(content.get("type", ""))
    if content_type == "video" and _media_field(content, "gifPlayback", "gif_playback"):
        return "gif"
    if content_type == "audio" and _media_field(content, "ptt", "ptt"):
        return "ptt"
    return content_type


def _spread(content: MessageDict) -> dict[str, Any]:
    """Copy user fields except the send-envelope keys (mirrors ``spread``)."""
    excluded = {
        "type",
        "media",
        "fileLength",
        "file_length",
        "mimetype",
        "messageContextInfo",
        "message_context_info",
    }
    return {key: content[key] for key in content if key not in excluded}


def _upload_summary(uploaded: UploadResult) -> WaMessageUploadInfo:
    return WaMessageUploadInfo(
        url=uploaded.url,
        direct_path=uploaded.direct_path,
        file_sha256=bytes(uploaded.file_sha256),
        file_length=uploaded.file_length,
        metadata_url=uploaded.metadata_url,
    )


async def _build_media_message(
    options: WaMediaMessageOptions, content: MessageDict, ctx: Any
) -> WaMessageBuildResult:
    """Build one media message: probe, encrypt, upload (mirrors TS)."""
    if content.get("type") == "sticker-pack":
        return await _build_sticker_pack_media_message(options, content)
    client_media = _client_media()
    work = dict(content)
    processor_ctx = {"logger": client_media.get_scoped_media_logger(options.logger)}

    if client_media.should_normalize_voice_note(options.media, _proc_view(work)):
        normalizer = getattr(options.media.processor, "normalize_voice_note", None)
        if callable(normalizer):
            try:
                normalized = await normalizer(work.get("media"), processor_ctx)
                if normalized is not None:
                    work = {
                        **work,
                        "media": normalized,
                        "mimetype": _VOICE_NOTE_MIMETYPE,
                    }
            except Exception as error:
                options.logger.warn(
                    "voice note normalize failed, sending original media",
                    {"message": str(to_error(error))},
                )

    media_value = work.get("media")
    needs_mimetype_detection = (
        not _media_field(work, "mimetype", "mimetype")
        and work.get("type") != "sticker"
        and getattr(getattr(options.media, "processor", None), "detect_mimetype", None)
        is not None
        and client_media.is_readable_stream(media_value)
    )
    needs_temp_file = (
        client_media.has_media_processing_tasks(options.media, _proc_view(work))
        or (
            work.get("type") == "sticker"
            and work.get("firstFrameLength") is None
            and work.get("first_frame_length") is None
        )
        or needs_mimetype_detection
    )
    if media_value is None:
        raise ValueError("media message requires media bytes, a path, or a stream")
    resolved = await client_media.resolve_media_inputs(needs_temp_file, media_value)
    mimetype = await _resolve_mimetype_with_detector(
        options, work, resolved.get("processor_input"), processor_ctx
    )

    close_upload_handle = resolved.get("temp_file_path") is not None or isinstance(
        media_value, str
    )
    try:
        first_frame_length: int | None = None
        if work.get("type") == "sticker":
            explicit = _media_field(work, "firstFrameLength", "first_frame_length")
            detected: int | None = None
            processor_input = resolved.get("processor_input")
            if explicit is None and processor_input is not None:
                header = (
                    await client_media.read_file_head(processor_input, 100)
                    if isinstance(processor_input, str)
                    else bytes(processor_input)[:100]
                )
                anim = client_media.parse_webp_animation(header)
                if anim is not None:
                    detected = anim.first_frame_length
            first_frame_length = explicit if explicit is not None else detected

        upload_type = _resolve_upload_type(work)
        upload_input = {
            "source": resolved["upload_media"],
            "crypto_type": upload_type,
            "upload_path": _resolve_upload_path(upload_type),
            "content_type": mimetype,
            "sidecar": work.get("type") in ("video", "ptv", "audio"),
            "first_frame_length": first_frame_length
            if work.get("type") == "sticker"
            else None,
            "log_label": None,
            "timeout_ms": None,
            "signal": None,
            "media_key": None,
        }
        upload_task: Awaitable[UploadResult] = upload_media(options, upload_input)
        process_task: Awaitable[Any] = client_media.run_media_processor(
            options.media,
            resolved.get("processor_input"),
            _proc_view(work),
            options.logger,
        )
        settled: tuple[Any, Any] = await asyncio.gather(
            upload_task, process_task, return_exceptions=True
        )
        if isinstance(settled[0], BaseException):
            raise settled[0]
        if isinstance(settled[1], BaseException):
            raise settled[1]
        uploaded: UploadResult = settled[0]
        processed: Any = settled[1]
        media_key_timestamp = _now_seconds(options)
        common: dict[str, Any] = {
            "url": uploaded.url,
            "fileSha256": bytes(uploaded.file_sha256),
            "fileLength": uploaded.file_length,
            "mediaKey": bytes(uploaded.media_key),
            "fileEncSha256": bytes(uploaded.file_enc_sha256),
            "directPath": uploaded.direct_path,
            "mediaKeyTimestamp": media_key_timestamp,
            "mimetype": mimetype,
        }
        content_type = str(work.get("type", ""))
        if content_type == "image":
            inner = {
                **_spread(work),
                **common,
                "width": _media_field(work, "width", "width")
                if _media_field(work, "width", "width") is not None
                else processed.jpeg_thumbnail and processed.width,
                "height": _media_field(work, "height", "height")
                if _media_field(work, "height", "height") is not None
                else processed.jpeg_thumbnail and processed.height,
                "jpegThumbnail": _media_field(work, "jpegThumbnail", "jpeg_thumbnail")
                if _media_field(work, "jpegThumbnail", "jpeg_thumbnail") is not None
                else processed.jpeg_thumbnail,
            }
            return WaMessageBuildResult(
                message={"imageMessage": inner}, upload=_upload_summary(uploaded)
            )
        if content_type in ("video", "ptv"):
            key = "videoMessage" if content_type == "video" else "ptvMessage"
            inner = {
                **_spread(work),
                **common,
                "seconds": _media_field(work, "seconds", "seconds")
                if _media_field(work, "seconds", "seconds") is not None
                else processed.seconds,
                "width": _media_field(work, "width", "width")
                if _media_field(work, "width", "width") is not None
                else processed.width,
                "height": _media_field(work, "height", "height")
                if _media_field(work, "height", "height") is not None
                else processed.height,
                "jpegThumbnail": _media_field(work, "jpegThumbnail", "jpeg_thumbnail")
                if _media_field(work, "jpegThumbnail", "jpeg_thumbnail") is not None
                else processed.jpeg_thumbnail,
                "streamingSidecar": uploaded.streaming_sidecar,
            }
            if content_type == "video":
                inner["metadataUrl"] = uploaded.metadata_url
            return WaMessageBuildResult(
                message={key: inner}, upload=_upload_summary(uploaded)
            )
        if content_type == "audio":
            inner = {
                **_spread(work),
                **common,
                "seconds": _media_field(work, "seconds", "seconds")
                if _media_field(work, "seconds", "seconds") is not None
                else processed.seconds,
                "streamingSidecar": uploaded.streaming_sidecar,
                "waveform": _media_field(work, "waveform", "waveform")
                if _media_field(work, "waveform", "waveform") is not None
                else processed.waveform,
            }
            return WaMessageBuildResult(
                message={"audioMessage": inner}, upload=_upload_summary(uploaded)
            )
        if content_type == "document":
            file_name = _media_field(work, "fileName", "file_name")
            inner = {
                **_spread(work),
                **common,
                "fileName": file_name if file_name is not None else "file",
                "title": _media_field(work, "title", "title")
                if _media_field(work, "title", "title") is not None
                else file_name,
                "jpegThumbnail": _media_field(work, "jpegThumbnail", "jpeg_thumbnail")
                if _media_field(work, "jpegThumbnail", "jpeg_thumbnail") is not None
                else processed.jpeg_thumbnail,
            }
            return WaMessageBuildResult(
                message={"documentMessage": inner}, upload=_upload_summary(uploaded)
            )
        if content_type == "sticker":
            explicit_length = _media_field(
                work, "firstFrameLength", "first_frame_length"
            )
            inner = {
                **_spread(work),
                **common,
                "width": _media_field(work, "width", "width")
                if _media_field(work, "width", "width") is not None
                else processed.width,
                "height": _media_field(work, "height", "height")
                if _media_field(work, "height", "height") is not None
                else processed.height,
                "pngThumbnail": _media_field(work, "pngThumbnail", "png_thumbnail")
                if _media_field(work, "pngThumbnail", "png_thumbnail") is not None
                else processed.png_thumbnail,
                "isAnimated": _media_field(work, "isAnimated", "is_animated")
                if _media_field(work, "isAnimated", "is_animated") is not None
                else (
                    processed.is_animated
                    if processed.is_animated is not None
                    else first_frame_length is not None
                ),
                "firstFrameLength": explicit_length
                if explicit_length is not None
                else uploaded.first_frame_length,
                "firstFrameSidecar": _media_field(
                    work, "firstFrameSidecar", "first_frame_sidecar"
                )
                if _media_field(work, "firstFrameSidecar", "first_frame_sidecar")
                is not None
                else uploaded.first_frame_sidecar,
                "stickerSentTs": _media_field(work, "stickerSentTs", "sticker_sent_ts")
                if _media_field(work, "stickerSentTs", "sticker_sent_ts") is not None
                else _now_ms(options),
            }
            return WaMessageBuildResult(
                message={"stickerMessage": inner}, upload=_upload_summary(uploaded)
            )
        raise ValueError(f"unsupported media message type: {content_type}")
    finally:
        if close_upload_handle:
            handle = resolved.get("upload_media")
            if callable(getattr(handle, "close", None)):
                await asyncio.to_thread(handle.close)
        if resolved.get("temp_file_path"):
            await client_media.cleanup_temp_file(resolved["temp_file_path"])


def _proc_view(content: MessageDict) -> dict[str, Any]:
    """Both-case view of send content for the snake_case processor helpers."""
    pairs = (
        ("jpegThumbnail", "jpeg_thumbnail"),
        ("pngThumbnail", "png_thumbnail"),
        ("isAnimated", "is_animated"),
        ("firstFrameLength", "first_frame_length"),
        ("firstFrameSidecar", "first_frame_sidecar"),
        ("messageContextInfo", "message_context_info"),
        ("fileLength", "file_length"),
        ("gifPlayback", "gif_playback"),
        ("stickerSentTs", "sticker_sent_ts"),
    )
    view = dict(content)
    for camel, snake in pairs:
        if view.get(camel) is not None and view.get(snake) is None:
            view[snake] = view[camel]
        elif view.get(snake) is not None and view.get(camel) is None:
            view[camel] = view[snake]
    return view


async def _resolve_mimetype_with_detector(
    options: WaMediaMessageOptions,
    content: MessageDict,
    processor_input: bytes | str | None,
    processor_ctx: Any,
) -> str:
    mimetype = _media_field(content, "mimetype", "mimetype")
    if mimetype:
        return str(mimetype)
    if content.get("type") == "sticker":
        return "image/webp"
    detector = getattr(
        getattr(options.media, "processor", None), "detect_mimetype", None
    )
    if callable(detector) and processor_input is not None:
        detected = await detector(processor_input, processor_ctx)
        if detected:
            return str(detected)
    raise ValueError(
        f"mimetype is required for {content.get('type')} messages "
        "(or configure a WaMediaProcessor with detectMimetype)"
    )


def _sticker_pack_origin() -> int:
    """Proto enum value for a user-created sticker pack (keeps lines short)."""
    return int(
        WAProto_pb2.Message.StickerPackMessage.StickerPackOrigin.Value("USER_CREATED")
    )


def _coerce_sticker_pack(content: MessageDict) -> WaSendStickerPackMessage:
    """Build the typed sticker-pack input from a send-content dict."""
    if isinstance(content, WaSendStickerPackMessage):
        return content
    stickers: list[WaSendStickerPackStickerInput] = []
    for sticker in content.get("stickers", []) or []:
        if isinstance(sticker, Mapping):
            stickers.append(
                WaSendStickerPackStickerInput(
                    media=sticker.get("media", b""),
                    file_name=str(
                        sticker.get("fileName", sticker.get("file_name", ""))
                    ),
                    emojis=tuple(sticker.get("emojis", ())),
                    is_animated=sticker.get("isAnimated", sticker.get("is_animated")),
                    is_lottie=sticker.get("isLottie", sticker.get("is_lottie")),
                    mimetype=sticker.get("mimetype"),
                )
            )
    tray = content.get("trayIcon", content.get("tray_icon"))
    tray_icon: WaSendStickerPackTrayIcon | None = None
    if isinstance(tray, Mapping):
        tray_icon = WaSendStickerPackTrayIcon(
            media=tray.get("media", b""),
            file_name=str(tray.get("fileName", tray.get("file_name", ""))),
        )
    return WaSendStickerPackMessage(
        sticker_pack_id=str(
            content.get("stickerPackId", content.get("sticker_pack_id", ""))
        ),
        name=str(content.get("name", "")),
        publisher=str(content.get("publisher", "")),
        stickers=tuple(stickers),
        tray_icon=tray_icon,
        cover_thumbnail=content.get("coverThumbnail", content.get("cover_thumbnail")),
        message_context_info=content.get(
            "messageContextInfo", content.get("message_context_info")
        ),
    )


async def _build_sticker_pack_media_message(
    options: WaMediaMessageOptions, content: MessageDict
) -> WaMessageBuildResult:
    """Encrypt and upload a sticker pack plus its cover (mirrors TS)."""
    typed = _coerce_sticker_pack(content)
    validate_sticker_pack_input(typed)
    cover_thumbnail = typed.cover_thumbnail
    if cover_thumbnail is None:
        raise ValueError(
            "sticker pack send requires coverThumbnail for non-newsletter recipients"
        )

    media_key = WaMediaCrypto.generate_media_key()
    zip_entries = [
        MediaStickerPackZipEntry(file_name=entry.file_name, source=entry.source)
        for entry in to_sticker_pack_zip_entries(typed)
    ]
    zip_stream = create_sticker_pack_zip_stream(zip_entries)
    zip_bytes = b"".join(zip_stream)

    cover_source = cover_thumbnail
    if isinstance(cover_source, str):
        client_media = _client_media()
        await client_media.assert_readable_file(cover_source)

    bundle, cover = await asyncio.gather(
        upload_media(
            options,
            {
                "source": zip_bytes,
                "crypto_type": "sticker-pack",
                "upload_path": MEDIA_UPLOAD_PATHS["sticker-pack"],
                "content_type": "application/zip",
                "media_key": media_key,
                "sidecar": False,
                "log_label": "sending sticker pack bundle upload",
            },
        ),
        upload_media(
            options,
            {
                "source": cover_source,
                "crypto_type": "thumbnail-sticker-pack",
                "upload_path": MEDIA_UPLOAD_PATHS["thumbnail-sticker-pack"],
                "content_type": "image/jpeg",
                "media_key": media_key,
                "sidecar": False,
                "log_label": "sending sticker pack thumbnail upload",
            },
        ),
    )
    assert isinstance(bundle, UploadResult) and isinstance(cover, UploadResult)
    if cover.file_length == 0:
        raise ValueError("sticker pack coverThumbnail is empty")

    tray = typed.tray_icon
    tray_file_name = tray.file_name if tray is not None else ""
    message: MessageDict = {
        "stickerPackMessage": {
            "stickerPackId": typed.sticker_pack_id,
            "name": typed.name,
            "publisher": typed.publisher,
            "stickers": to_sticker_pack_proto_stickers(typed),
            "fileLength": bundle.file_length,
            "fileSha256": bytes(bundle.file_sha256),
            "fileEncSha256": bytes(bundle.file_enc_sha256),
            "mediaKey": bytes(media_key),
            "mediaKeyTimestamp": _now_seconds(options),
            "directPath": bundle.direct_path,
            "thumbnailDirectPath": cover.direct_path,
            "thumbnailSha256": bytes(cover.file_sha256),
            "thumbnailEncSha256": bytes(cover.file_enc_sha256),
            "thumbnailWidth": _media_field(content, "thumbnailWidth", "thumbnail_width")
            if _media_field(content, "thumbnailWidth", "thumbnail_width") is not None
            else 252,
            "thumbnailHeight": _media_field(
                content, "thumbnailHeight", "thumbnail_height"
            )
            if _media_field(content, "thumbnailHeight", "thumbnail_height") is not None
            else 252,
            "trayIconFileName": tray_file_name,
            "stickerPackSize": bundle.file_length,
            "stickerPackOrigin": _sticker_pack_origin(),
            "imageDataHash": bytes_to_base64(bytes(cover.file_sha256)),
            "caption": content.get("caption"),
            "packDescription": _media_field(
                content, "packDescription", "pack_description"
            ),
        }
    }
    return WaMessageBuildResult(
        message=message,
        upload=WaMessageUploadInfo(
            url=bundle.url,
            direct_path=bundle.direct_path,
            file_sha256=bytes(bundle.file_sha256),
            file_length=bundle.file_length,
        ),
    )


__all__ = [
    "WA_MESSAGE_SECRET_BYTES",
    "WA_PIN_DEFAULT_DURATION_SECS",
    "WA_USE_CASE_SECRET_MODIFICATION_TYPES",
    "UploadResult",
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
