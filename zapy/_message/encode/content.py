"""Message content helpers (mirrors ``src/message/encode/content.ts``).

Messages are plain ``dict`` trees mirroring ``Proto.IMessage``: each key is a
protobuf field name and each value is either a scalar, a nested ``dict``, or
``None`` for an explicitly-cleared field. Presence is therefore always tested
with ``is not None`` (an empty ``dict`` is a present submessage, matching the
TypeScript truthiness of ``{}``).
"""

from __future__ import annotations

from typing import Any, Literal, TypedDict

MessageDict = dict[str, Any]

# Stanza attribute vocabularies, verbatim ``src/protocol/message.ts``.
WA_STANZA_MSG_TYPES: dict[str, str] = {
    "TEXT": "text",
    "MEDIA": "media",
    "MEDIA_NOTIFY": "medianotify",
    "PAY": "pay",
    "POLL": "poll",
    "REACTION": "reaction",
    "EVENT": "event",
}
WA_EDIT_ATTRS: dict[str, str] = {
    "MESSAGE_EDIT": "1",
    "PIN_IN_CHAT": "2",
    "NEWSLETTER_EDIT": "3",
    "SENDER_REVOKE": "7",
    "ADMIN_REVOKE": "8",
}
WA_POLL_META_TYPES: dict[str, str] = {
    "CREATION": "creation",
    "VOTE": "vote",
    "RESULT_SNAPSHOT": "result_snapshot",
    "EDIT": "edit",
}
WA_EVENT_META_TYPES: dict[str, str] = {
    "CREATION": "creation",
    "RESPONSE": "response",
    "EDIT": "edit",
}
WA_ENC_MEDIA_TYPES: dict[str, str] = {
    "IMAGE": "image",
    "VIDEO": "video",
    "PTV": "ptv",
    "AUDIO": "audio",
    "PTT": "ptt",
    "LOCATION": "location",
    "LIVE_LOCATION": "livelocation",
    "VCARD": "vcard",
    "CONTACT_ARRAY": "contact_array",
    "DOCUMENT": "document",
    "URL": "url",
    "GIF": "gif",
    "STICKER": "sticker",
    "STICKER_PACK": "sticker_pack",
    "LIST": "list",
    "LIST_RESPONSE": "list_response",
    "BUTTON": "button",
    "BUTTON_RESPONSE": "buttons_response",
    "ORDER": "order",
    "PRODUCT": "product",
    "NATIVE_FLOW_RESPONSE": "native_flow_response",
    "GROUP_HISTORY": "group_history",
    "COLLECTION": "collection",
}

# ``proto.Message.ProtocolMessage.Type`` numeric values (see ``WAProto.proto``).
_PROTOCOL_MESSAGE_TYPE_REVOKE = 0
_PROTOCOL_MESSAGE_TYPE_EPHEMERAL_SYNC_RESPONSE = 4
_PROTOCOL_MESSAGE_TYPE_MESSAGE_EDIT = 14
_PROTOCOL_MESSAGE_TYPE_REQUEST_WELCOME_MESSAGE = 18

# ``proto.Message.SecretEncryptedMessage.SecretEncType`` numeric values.
_SECRET_ENC_EVENT_EDIT = 1
_SECRET_ENC_MESSAGE_EDIT = 2
_SECRET_ENC_MESSAGE_SCHEDULE = 3
_SECRET_ENC_POLL_EDIT = 4
_SECRET_ENC_POLL_ADD_OPTION = 5

# ``proto.KeepType.UNDO_KEEP_FOR_ALL`` numeric value.
_KEEP_TYPE_UNDO_KEEP_FOR_ALL = 2

# Content keys that carry a payload but do not end in ``Message``.
UNSUFFIXED_CONTENT_KEYS = frozenset(
    {"conversation", "messageHistoryBundle", "messageHistoryNotice"}
)

_VIEW_ONCE_MEDIA_FIELDS = ("imageMessage", "videoMessage", "ptvMessage", "audioMessage")

# Envelope layers unwrapped by ``unwrap_message_once``, in oracle order.
_ENVELOPE_FIELDS = (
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

WaButtonAddonKind = Literal[
    "list", "interactive", "payment_info", "order_details", "form_message"
]


class MessageMetaAttrs(TypedDict, total=False):
    polltype: str
    event_type: str
    view_once: str


class WaOutboundMessageAttrs(TypedDict):
    buttonAddonKind: WaButtonAddonKind | None
    typeAttr: str
    edit: str | None
    mediatype: str | None
    metaAttrs: MessageMetaAttrs | None
    decryptFail: Literal["hide"] | None


def _sub(msg: MessageDict, field: str) -> MessageDict | None:
    sub = msg.get(field)
    return sub if isinstance(sub, dict) else None


def _secret_enc_type(msg: MessageDict) -> Any:
    secret = _sub(msg, "secretEncryptedMessage")
    return secret.get("secretEncType") if secret is not None else None


def get_content_type(content: MessageDict | None) -> str | None:
    """Return the content-type key of a message, or ``None`` when empty."""
    if content is None:
        return None
    for key, value in content.items():
        if value is None:
            continue
        if key == "senderKeyDistributionMessage":
            continue
        if key in UNSUFFIXED_CONTENT_KEYS or "Message" in key:
            return key
    return None


def resolve_message_target(ref: MessageDict) -> MessageDict:
    """Normalize a reply/edit target to its message key."""
    if "rawNode" not in ref:
        return ref
    key = ref.get("key")
    if not isinstance(key, dict) or not isinstance(key.get("id"), str):
        raise ValueError("message event used as a target is missing key.id")
    return key


def is_send_media_message(content: object) -> bool:
    if not isinstance(content, dict) or "type" not in content:
        return False
    if "media" in content:
        return True
    return content.get("type") == "sticker-pack" and "stickers" in content


def is_send_text_message(content: object) -> bool:
    return (
        isinstance(content, dict)
        and "type" in content
        and content.get("type") == "text"
        and "text" in content
    )


def is_send_reaction_message(content: object) -> bool:
    return (
        isinstance(content, dict)
        and "type" in content
        and content.get("type") == "reaction"
        and "target" in content
    )


def is_send_revoke_message(content: object) -> bool:
    return (
        isinstance(content, dict)
        and "type" in content
        and content.get("type") == "revoke"
        and "target" in content
    )


def is_send_pin_message(content: object) -> bool:
    if (
        not isinstance(content, dict)
        or "type" not in content
        or "target" not in content
    ):
        return False
    return content.get("type") in ("pin", "unpin")


def is_send_keep_message(content: object) -> bool:
    if (
        not isinstance(content, dict)
        or "type" not in content
        or "target" not in content
    ):
        return False
    return content.get("type") in ("keep", "unkeep")


def is_send_poll_message(content: object) -> bool:
    return (
        isinstance(content, dict)
        and "type" in content
        and content.get("type") == "poll"
        and "name" in content
        and "options" in content
    )


def is_send_poll_vote_message(content: object) -> bool:
    return (
        isinstance(content, dict)
        and "type" in content
        and content.get("type") == "poll-vote"
        and "poll" in content
        and "selectedOptionNames" in content
    )


def is_send_event_message(content: object) -> bool:
    return (
        isinstance(content, dict)
        and "type" in content
        and content.get("type") == "event"
        and "name" in content
        and "startTime" in content
    )


def is_send_event_response_message(content: object) -> bool:
    return (
        isinstance(content, dict)
        and "type" in content
        and content.get("type") == "event-response"
        and "event" in content
        and "response" in content
    )


def is_send_typed_message(content: object) -> bool:
    return (
        is_send_text_message(content)
        or is_send_reaction_message(content)
        or is_send_revoke_message(content)
        or is_send_pin_message(content)
        or is_send_keep_message(content)
        or is_send_poll_message(content)
        or is_send_poll_vote_message(content)
        or is_send_event_message(content)
        or is_send_event_response_message(content)
        or is_send_media_message(content)
    )


def is_send_addon_crypto_message(content: object) -> bool:
    return is_send_poll_vote_message(content) or is_send_event_response_message(content)


def supports_view_once(message: MessageDict) -> bool:
    return any(message.get(field) is not None for field in _VIEW_ONCE_MEDIA_FIELDS)


def wrap_as_view_once(message: MessageDict) -> MessageDict:
    if (
        message.get("viewOnceMessage") is not None
        or message.get("viewOnceMessageV2") is not None
    ):
        return message
    for field in _VIEW_ONCE_MEDIA_FIELDS:
        media = message.get(field)
        if media is not None:
            wrapped = dict(message)
            wrapped[field] = (
                {**media, "viewOnce": True} if isinstance(media, dict) else media
            )
            return wrapped
    return message


def unwrap_message_once(msg: MessageDict) -> MessageDict | None:
    """Return the inner message of a single envelope layer, or ``None``."""
    for field in _ENVELOPE_FIELDS:
        sub = msg.get(field)
        if isinstance(sub, dict):
            inner = sub.get("message")
            if isinstance(inner, dict):
                return inner
    return None


def unwrap_message(message: MessageDict) -> MessageDict:
    """Descend every envelope layer and return the content-carrying message."""
    msg = message
    while True:
        inner = unwrap_message_once(msg)
        if inner is None:
            return msg
        msg = inner


def resolve_message_type_attr(message: MessageDict) -> str:
    return _resolve_message_type_attr_from(unwrap_message(message))


def _resolve_message_type_attr_from(msg: MessageDict) -> str:
    if (
        msg.get("reactionMessage") is not None
        or msg.get("encReactionMessage") is not None
    ):
        return WA_STANZA_MSG_TYPES["REACTION"]
    enc_type = _secret_enc_type(msg)
    if (
        msg.get("eventMessage") is not None
        or msg.get("encEventResponseMessage") is not None
        or enc_type == _SECRET_ENC_EVENT_EDIT
    ):
        return WA_STANZA_MSG_TYPES["EVENT"]
    if (
        msg.get("pollCreationMessage") is not None
        or msg.get("pollCreationMessageV2") is not None
        or msg.get("pollCreationMessageV3") is not None
        or msg.get("pollCreationMessageV5") is not None
        or msg.get("pollCreationMessageV6") is not None
        or msg.get("pollUpdateMessage") is not None
        or enc_type == _SECRET_ENC_POLL_EDIT
        or enc_type == _SECRET_ENC_POLL_ADD_OPTION
    ):
        return WA_STANZA_MSG_TYPES["POLL"]
    extended = _sub(msg, "extendedTextMessage")
    if extended is not None:
        matched = extended.get("matchedText")
        if isinstance(matched, str) and matched.strip() != "":
            return WA_STANZA_MSG_TYPES["MEDIA"]
    if (
        (msg.get("conversation") is not None)
        or (extended is not None and extended.get("matchedText") is None)
        or msg.get("protocolMessage") is not None
        or msg.get("interactiveMessage") is not None
        or msg.get("keepInChatMessage") is not None
        or msg.get("requestPhoneNumberMessage") is not None
        or msg.get("editedMessage") is not None
        or msg.get("pinInChatMessage") is not None
        or msg.get("encCommentMessage") is not None
        or msg.get("newsletterAdminInviteMessage") is not None
        or msg.get("pollResultSnapshotMessage") is not None
        or msg.get("pollResultSnapshotMessageV3") is not None
        or msg.get("templateButtonReplyMessage") is not None
        or msg.get("messageHistoryNotice") is not None
        or msg.get("richResponseMessage") is not None
        or msg.get("botForwardedMessage") is not None
        or enc_type == _SECRET_ENC_MESSAGE_EDIT
        or enc_type == _SECRET_ENC_MESSAGE_SCHEDULE
    ):
        return WA_STANZA_MSG_TYPES["TEXT"]
    return WA_STANZA_MSG_TYPES["MEDIA"]


_REVOKED_REACTION_TEXT = ""


def resolve_decrypt_fail_attr(message: MessageDict) -> Literal["hide"] | None:
    return _resolve_decrypt_fail_attr_from(unwrap_message(message))


def _resolve_decrypt_fail_attr_from(msg: MessageDict) -> Literal["hide"] | None:
    secret_enc_type = _secret_enc_type(msg)
    poll_update = _sub(msg, "pollUpdateMessage")
    if (
        msg.get("reactionMessage") is not None
        or msg.get("encReactionMessage") is not None
        or (poll_update is not None and poll_update.get("vote") is not None)
        or msg.get("keepInChatMessage") is not None
        or msg.get("editedMessage") is not None
        or msg.get("pinInChatMessage") is not None
        or msg.get("encCommentMessage") is not None
        or msg.get("encEventResponseMessage") is not None
        or secret_enc_type == _SECRET_ENC_EVENT_EDIT
        or secret_enc_type == _SECRET_ENC_POLL_EDIT
        or secret_enc_type == _SECRET_ENC_POLL_ADD_OPTION
        or msg.get("messageHistoryNotice") is not None
    ):
        return "hide"
    protocol = _sub(msg, "protocolMessage")
    if protocol is not None:
        protocol_type = protocol.get("type")
        if (
            protocol_type == _PROTOCOL_MESSAGE_TYPE_EPHEMERAL_SYNC_RESPONSE
            or protocol_type == _PROTOCOL_MESSAGE_TYPE_REQUEST_WELCOME_MESSAGE
            or protocol.get("editedMessage") is not None
        ):
            return "hide"
    return None


def needs_secret_persistence(message: MessageDict) -> bool:
    msg = unwrap_message(message)
    if (
        msg.get("pollCreationMessage") is not None
        or msg.get("pollCreationMessageV2") is not None
        or msg.get("pollCreationMessageV3") is not None
        or msg.get("pollCreationMessageV4") is not None
        or msg.get("pollCreationMessageV5") is not None
        or msg.get("pollCreationMessageV6") is not None
        or msg.get("eventMessage") is not None
    ):
        return True
    for holder in (message, msg):
        context = _sub(holder, "messageContextInfo")
        if context is not None and context.get("botMetadata") is not None:
            return True
    return False


def resolve_edit_attr(message: MessageDict) -> str | None:
    return _resolve_edit_attr_from(unwrap_message(message))


def _resolve_edit_attr_from(msg: MessageDict) -> str | None:
    protocol = _sub(msg, "protocolMessage")
    if protocol is not None:
        protocol_type = protocol.get("type")
        if protocol_type == _PROTOCOL_MESSAGE_TYPE_REVOKE:
            key = _sub(protocol, "key")
            if key is not None and key.get("fromMe") is False:
                return WA_EDIT_ATTRS["ADMIN_REVOKE"]
            return WA_EDIT_ATTRS["SENDER_REVOKE"]
        if protocol_type == _PROTOCOL_MESSAGE_TYPE_MESSAGE_EDIT:
            return WA_EDIT_ATTRS["MESSAGE_EDIT"]
        return None
    secret = _sub(msg, "secretEncryptedMessage")
    if secret is not None:
        enc_type = secret.get("secretEncType")
        if enc_type == _SECRET_ENC_EVENT_EDIT or enc_type == _SECRET_ENC_MESSAGE_EDIT:
            return WA_EDIT_ATTRS["MESSAGE_EDIT"]
    if msg.get("editedMessage") is not None:
        return WA_EDIT_ATTRS["MESSAGE_EDIT"]
    reaction = _sub(msg, "reactionMessage")
    if reaction is not None:
        if reaction.get("text") == _REVOKED_REACTION_TEXT:
            return WA_EDIT_ATTRS["SENDER_REVOKE"]
        return None
    keep = _sub(msg, "keepInChatMessage")
    if keep is not None:
        key = _sub(keep, "key")
        if (
            key is not None
            and key.get("fromMe") is True
            and keep.get("keepType") == _KEEP_TYPE_UNDO_KEEP_FOR_ALL
        ):
            return WA_EDIT_ATTRS["SENDER_REVOKE"]
        return None
    if msg.get("pinInChatMessage") is not None:
        return WA_EDIT_ATTRS["PIN_IN_CHAT"]
    return None


def resolve_enc_media_type(message: MessageDict) -> str | None:
    return _resolve_enc_media_type_from(unwrap_message(message))


def _resolve_enc_media_type_from(msg: MessageDict) -> str | None:
    if msg.get("imageMessage") is not None:
        return WA_ENC_MEDIA_TYPES["IMAGE"]
    if msg.get("stickerMessage") is not None:
        return WA_ENC_MEDIA_TYPES["STICKER"]
    if msg.get("stickerPackMessage") is not None:
        return WA_ENC_MEDIA_TYPES["STICKER_PACK"]
    if (
        msg.get("lottieStickerMessage") is not None
        or msg.get("audioStickerMessage") is not None
    ):
        return WA_ENC_MEDIA_TYPES["STICKER"]
    location = _sub(msg, "locationMessage")
    if location is not None:
        if location.get("isLive"):
            return WA_ENC_MEDIA_TYPES["LIVE_LOCATION"]
        return WA_ENC_MEDIA_TYPES["LOCATION"]
    if msg.get("contactMessage") is not None:
        return WA_ENC_MEDIA_TYPES["VCARD"]
    if msg.get("contactsArrayMessage") is not None:
        return WA_ENC_MEDIA_TYPES["CONTACT_ARRAY"]
    if msg.get("documentMessage") is not None:
        return WA_ENC_MEDIA_TYPES["DOCUMENT"]
    audio = _sub(msg, "audioMessage")
    if audio is not None:
        if audio.get("ptt"):
            return WA_ENC_MEDIA_TYPES["PTT"]
        return WA_ENC_MEDIA_TYPES["AUDIO"]
    video = _sub(msg, "videoMessage")
    if video is not None:
        if video.get("gifPlayback"):
            return WA_ENC_MEDIA_TYPES["GIF"]
        return WA_ENC_MEDIA_TYPES["VIDEO"]
    if msg.get("ptvMessage") is not None:
        return WA_ENC_MEDIA_TYPES["PTV"]
    if msg.get("buttonsMessage") is not None:
        return WA_ENC_MEDIA_TYPES["BUTTON"]
    if msg.get("buttonsResponseMessage") is not None:
        return WA_ENC_MEDIA_TYPES["BUTTON_RESPONSE"]
    if msg.get("listMessage") is not None:
        return WA_ENC_MEDIA_TYPES["LIST"]
    if msg.get("listResponseMessage") is not None:
        return WA_ENC_MEDIA_TYPES["LIST_RESPONSE"]
    if msg.get("orderMessage") is not None:
        return WA_ENC_MEDIA_TYPES["ORDER"]
    if msg.get("productMessage") is not None:
        return WA_ENC_MEDIA_TYPES["PRODUCT"]
    if msg.get("groupInviteMessage") is not None:
        return WA_ENC_MEDIA_TYPES["URL"]
    if msg.get("interactiveResponseMessage") is not None:
        return WA_ENC_MEDIA_TYPES["NATIVE_FLOW_RESPONSE"]
    if msg.get("messageHistoryBundle") is not None:
        return WA_ENC_MEDIA_TYPES["GROUP_HISTORY"]
    if msg.get("albumMessage") is not None:
        return WA_ENC_MEDIA_TYPES["COLLECTION"]
    extended = _sub(msg, "extendedTextMessage")
    if extended is not None:
        matched = extended.get("matchedText")
        if isinstance(matched, str) and matched.strip() != "":
            return WA_ENC_MEDIA_TYPES["URL"]
    return None


def resolve_button_addon_kind(message: MessageDict) -> WaButtonAddonKind | None:
    return _resolve_button_addon_kind_from(unwrap_message(message))


def _resolve_native_flow_addon_kind(native_flow: MessageDict) -> WaButtonAddonKind:
    buttons = native_flow.get("buttons")
    first_name: Any = None
    if isinstance(buttons, (list, tuple)) and buttons:
        first = buttons[0]
        if isinstance(first, dict):
            first_name = first.get("name")
    if first_name == "payment_info":
        return "payment_info"
    if first_name == "review_and_pay":
        return "order_details"
    if first_name == "form_message":
        return "form_message"
    return "interactive"


def _resolve_button_addon_kind_from(msg: MessageDict) -> WaButtonAddonKind | None:
    if msg.get("listMessage") is not None:
        return "list"
    if msg.get("buttonsMessage") is not None:
        return "interactive"
    interactive = _sub(msg, "interactiveMessage")
    if interactive is None:
        return None
    native_flow = _sub(interactive, "nativeFlowMessage")
    if native_flow is None:
        return None
    return _resolve_native_flow_addon_kind(native_flow)


def resolve_outbound_message_attrs(message: MessageDict) -> WaOutboundMessageAttrs:
    msg = unwrap_message(message)
    return {
        "buttonAddonKind": _resolve_button_addon_kind_from(msg),
        "typeAttr": _resolve_message_type_attr_from(msg),
        "edit": _resolve_edit_attr_from(msg),
        "mediatype": _resolve_enc_media_type_from(msg),
        "metaAttrs": _resolve_meta_attrs_from(message, msg),
        "decryptFail": _resolve_decrypt_fail_attr_from(msg),
    }


def resolve_meta_attrs(message: MessageDict) -> MessageMetaAttrs | None:
    return _resolve_meta_attrs_from(message, unwrap_message(message))


def _resolve_meta_attrs_from(
    message: MessageDict, msg: MessageDict
) -> MessageMetaAttrs | None:
    polltype: str | None = None
    event_type: str | None = None
    view_once: str | None = None
    if (
        msg.get("pollCreationMessage") is not None
        or msg.get("pollCreationMessageV2") is not None
        or msg.get("pollCreationMessageV3") is not None
        or msg.get("pollCreationMessageV5") is not None
        or msg.get("pollCreationMessageV6") is not None
    ):
        polltype = WA_POLL_META_TYPES["CREATION"]
    elif msg.get("pollUpdateMessage") is not None:
        polltype = WA_POLL_META_TYPES["VOTE"]
    elif _secret_enc_type(msg) == _SECRET_ENC_POLL_EDIT:
        polltype = WA_POLL_META_TYPES["EDIT"]
    elif _secret_enc_type(msg) == _SECRET_ENC_POLL_ADD_OPTION:
        polltype = WA_POLL_META_TYPES["EDIT"]
    if msg.get("eventMessage") is not None:
        event_type = WA_EVENT_META_TYPES["CREATION"]
    elif msg.get("encEventResponseMessage") is not None:
        event_type = WA_EVENT_META_TYPES["RESPONSE"]
    elif _secret_enc_type(msg) == _SECRET_ENC_EVENT_EDIT:
        event_type = WA_EVENT_META_TYPES["EDIT"]
    if (
        message.get("viewOnceMessage") is not None
        or message.get("viewOnceMessageV2") is not None
    ):
        view_once = "true"
    elif any(
        (_sub(msg, field) or {}).get("viewOnce") for field in _VIEW_ONCE_MEDIA_FIELDS
    ):
        view_once = "true"
    if polltype is None and event_type is None and view_once is None:
        return None
    attrs: MessageMetaAttrs = {}
    if polltype is not None:
        attrs["polltype"] = polltype
    if event_type is not None:
        attrs["event_type"] = event_type
    if view_once is not None:
        attrs["view_once"] = view_once
    return attrs
