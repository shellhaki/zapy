"""Message stanza vocabularies (mirrors ``src/protocol/message.ts``)."""

from __future__ import annotations

WA_MESSAGE_TAGS: dict[str, str] = {
    "MESSAGE": "message",
    "ENC": "enc",
    "RECEIPT": "receipt",
    "ACK": "ack",
    "ERROR": "error",
}

WA_ENC_CIPHERTEXT_TYPES: dict[str, str] = {
    "MESSAGE": "msg",
    "PREKEY": "pkmsg",
    "SENDER_KEY": "skmsg",
    "MESSAGE_SECRET": "msmsg",
}

WA_ADDRESSING_MODES: dict[str, str] = {
    "PN": "pn",
    "LID": "lid",
}

WA_MESSAGE_TYPES: dict[str, str] = {
    "ENC_VERSION": "2",
    "MEDIA_NOTIFY": "medianotify",
    "ACK_TYPE_ERROR": "error",
    "ACK_CLASS_ERROR": "error",
    "ACK_CLASS_MESSAGE": "message",
    "ACK_CLASS_CALL": "call",
    "RECEIPT_TYPE_DELIVERY": "delivery",
    "RECEIPT_TYPE_SENDER": "sender",
    "RECEIPT_TYPE_INACTIVE": "inactive",
    "RECEIPT_TYPE_READ": "read",
    "RECEIPT_TYPE_READ_SELF": "read-self",
    "RECEIPT_TYPE_PLAYED": "played",
    "RECEIPT_TYPE_PLAYED_SELF": "played-self",
    "RECEIPT_TYPE_HISTORY_SYNC": "hist_sync",
    "RECEIPT_TYPE_PEER": "peer_msg",
    "RECEIPT_TYPE_SERVER_ERROR": "server-error",
    "RECEIPT_TYPE_RETRY": "retry",
    "RECEIPT_TYPE_ENC_REKEY_RETRY": "enc_rekey_retry",
    "RECEIPT_TYPE_VIEW": "view",
}

WA_RETRYABLE_ACK_CODES: tuple[str, ...] = ("408", "429", "500", "503")

WA_NACK_REASONS: dict[str, int] = {
    "STALE_GROUP_ADDRESSING_MODE": 421,
    "NEW_CHAT_MESSAGES_CAPPED": 475,
    "PARSING_ERROR": 487,
    "UNRECOGNIZED_STANZA": 488,
    "UNRECOGNIZED_STANZA_CLASS": 489,
    "UNRECOGNIZED_STANZA_TYPE": 490,
    "INVALID_PROTOBUF": 491,
    "INVALID_HOSTED_COMPANION_STANZA": 493,
    "MISSING_MESSAGE_SECRET": 495,
    "SIGNAL_ERROR_OLD_COUNTER": 496,
    "MESSAGE_DELETED_ON_PEER": 499,
    "UNHANDLED_ERROR": 500,
    "UNSUPPORTED_ADMIN_REVOKE": 550,
    "UNSUPPORTED_LID_GROUP": 551,
    "DB_OPERATION_FAILED": 552,
}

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


def normalize_ephemeral_setting_seconds(value: int | float) -> int:
    """`ephemeralSettingTimestamp` to Unix seconds (ms stamps are floored)."""
    return int(value // 1000) if value > 10_000_000_000 else int(value)
