"""Send-side message shapes (mirrors ``src/message/types.ts``).

``UserMediaFields<T>`` (the per-media proto fields the builder does not fill)
is represented as ``proto_fields``: an optional mapping merged over the
builder output. ``WaOutboundReceiptType`` values are verbatim from
``src/protocol/message.ts`` (``zapy._protocol.message``, landing with the
message layer).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, BinaryIO, Literal, Mapping

from zapy._message.context_info import WaSendContextInfo
from zapy._message.encode.content import MessageDict
from zapy._transport.types import BinaryNode

WaOutboundReceiptType = Literal[
    "read", "read-self", "played", "played-self", "inactive", "hist_sync"
]

MediaInput = bytes | bytearray | BinaryIO | str


@dataclass(frozen=True, slots=True)
class WaMessagePublishOptions:
    """Retry policy for publishing one encrypted message."""

    ack_timeout_ms: int | None = None
    max_attempts: int | None = None
    retry_delay_ms: int | None = None


@dataclass(frozen=True, slots=True)
class WaMessageAckMetadata:
    """Parsed fields of an inbound ``ack`` for a published message."""

    t: str | None = None
    sync: str | None = None
    phash: str | None = None
    refresh_lid: bool = False
    addressing_mode: Literal["pn", "lid"] | None = None
    count: int | None = None
    error: int | None = None


@dataclass(frozen=True, slots=True)
class WaMessageUploadInfo:
    """Media upload result attached to a publish."""

    url: str = ""
    direct_path: str = ""
    file_sha256: bytes = b""
    file_length: int = 0
    metadata_url: str | None = None


@dataclass(frozen=True, slots=True)
class WaMessagePublishResult:
    """Outcome of publishing one message."""

    id: str = ""
    attempts: int = 0
    ack_node: BinaryNode | None = None
    ack: WaMessageAckMetadata | None = None
    upload: WaMessageUploadInfo | None = None


@dataclass(frozen=True, slots=True)
class WaMessageBuildResult:
    """Built message proto plus optional upload info."""

    message: MessageDict | None = None
    upload: WaMessageUploadInfo | None = None


@dataclass(frozen=True, slots=True)
class WaMessageKey:
    """Proto ``MessageKey`` shape used to target an existing message."""

    remote_jid: str = ""
    id: str = ""
    from_me: bool = False
    participant: str | None = None


@dataclass(frozen=True, slots=True)
class WaMessageRef:
    """A received ``message`` event passed verbatim as a target."""

    raw_node: Any = None
    key: WaMessageKey | None = None


WaMessageTargetInput = WaMessageKey | WaMessageRef


@dataclass(frozen=True, slots=True)
class WaSendTextMessage:
    type: Literal["text"] = "text"
    text: str = ""
    context_info: WaSendContextInfo | None = None
    link_preview: bool | Mapping[str, Any] | None = None
    message_context_info: MessageDict | None = None


@dataclass(frozen=True, slots=True)
class WaSendReactionMessage:
    type: Literal["reaction"] = "reaction"
    emoji: str = ""
    target: WaMessageTargetInput | None = None
    sender_timestamp_ms: int | None = None
    message_context_info: MessageDict | None = None


@dataclass(frozen=True, slots=True)
class WaSendRevokeMessage:
    type: Literal["revoke"] = "revoke"
    target: WaMessageTargetInput | None = None
    message_context_info: MessageDict | None = None


@dataclass(frozen=True, slots=True)
class WaSendPinMessage:
    type: Literal["pin", "unpin"] = "pin"
    target: WaMessageTargetInput | None = None
    sender_timestamp_ms: int | None = None
    duration_secs: int | None = None
    message_context_info: MessageDict | None = None


@dataclass(frozen=True, slots=True)
class WaSendEditKey:
    """Id of the message being edited (``from_me`` forced true by the builder)."""

    id: str = ""
    participant: str | None = None
    timestamp_ms: int | None = None


@dataclass(frozen=True, slots=True)
class WaSendKeepMessage:
    type: Literal["keep", "unkeep"] = "keep"
    target: WaMessageTargetInput | None = None
    timestamp_ms: int | None = None
    message_context_info: MessageDict | None = None


@dataclass(frozen=True, slots=True)
class WaSendPollOptionInput:
    name: str = ""


@dataclass(frozen=True, slots=True)
class WaSendPollMessage:
    type: Literal["poll"] = "poll"
    name: str = ""
    options: tuple[str | WaSendPollOptionInput, ...] = ()
    selectable_count: int | None = None
    allow_add_option: bool | None = None
    hide_participant_name: bool | None = None
    context_info: WaSendContextInfo | None = None
    message_context_info: MessageDict | None = None


@dataclass(frozen=True, slots=True)
class WaSendPollParent:
    """Identity of the original poll a vote attaches to."""

    id: str = ""
    from_me: bool = False
    participant: str | None = None
    author_jid: str = ""
    message_secret: bytes = b""


@dataclass(frozen=True, slots=True)
class WaSendPollVoteMessage:
    type: Literal["poll-vote"] = "poll-vote"
    poll: WaSendPollParent | None = None
    selected_option_names: tuple[str, ...] = ()
    sender_timestamp_ms: int | None = None
    message_context_info: MessageDict | None = None


@dataclass(frozen=True, slots=True)
class WaSendEventLocation:
    latitude: float = 0.0
    longitude: float = 0.0
    name: str | None = None
    address: str | None = None


@dataclass(frozen=True, slots=True)
class WaSendEventMessage:
    type: Literal["event"] = "event"
    name: str = ""
    description: str | None = None
    start_time: int = 0
    end_time: int | None = None
    location: WaSendEventLocation | None = None
    join_link: str | None = None
    extra_guests_allowed: bool | None = None
    is_schedule_call: bool | None = None
    is_canceled: bool | None = None
    has_reminder: bool | None = None
    reminder_offset_sec: int | None = None
    context_info: WaSendContextInfo | None = None
    message_context_info: MessageDict | None = None


WaSendEventResponseType = Literal["going", "not_going", "maybe"]


@dataclass(frozen=True, slots=True)
class WaSendEventParent:
    id: str = ""
    from_me: bool = False
    participant: str | None = None
    author_jid: str = ""
    message_secret: bytes = b""


@dataclass(frozen=True, slots=True)
class WaSendEventResponseMessage:
    type: Literal["event-response"] = "event-response"
    event: WaSendEventParent | None = None
    response: WaSendEventResponseType = "going"
    extra_guest_count: int | None = None
    timestamp_ms: int | None = None
    message_context_info: MessageDict | None = None


@dataclass(frozen=True, slots=True)
class WaSendMediaBase:
    media: MediaInput = b""
    mimetype: str | None = None
    file_length: int | None = None
    context_info: WaSendContextInfo | None = None
    message_context_info: MessageDict | None = None
    proto_fields: Mapping[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class WaSendImageMessage(WaSendMediaBase):
    type: Literal["image"] = "image"


@dataclass(frozen=True, slots=True)
class WaSendVideoMessage(WaSendMediaBase):
    type: Literal["video"] = "video"


@dataclass(frozen=True, slots=True)
class WaSendPtvMessage(WaSendMediaBase):
    type: Literal["ptv"] = "ptv"


@dataclass(frozen=True, slots=True)
class WaSendAudioMessage(WaSendMediaBase):
    type: Literal["audio"] = "audio"


@dataclass(frozen=True, slots=True)
class WaSendDocumentMessage(WaSendMediaBase):
    type: Literal["document"] = "document"


@dataclass(frozen=True, slots=True)
class WaSendStickerMessage(WaSendMediaBase):
    type: Literal["sticker"] = "sticker"


@dataclass(frozen=True, slots=True)
class WaSendStickerPackStickerInput:
    media: bytes | str = b""
    file_name: str = ""
    emojis: tuple[str, ...] = ()
    is_animated: bool | None = None
    is_lottie: bool | None = None
    mimetype: str | None = None


@dataclass(frozen=True, slots=True)
class WaSendStickerPackTrayIcon:
    media: bytes | str = b""
    file_name: str = ""


@dataclass(frozen=True, slots=True)
class WaSendStickerPackMessage:
    type: Literal["sticker-pack"] = "sticker-pack"
    sticker_pack_id: str = ""
    name: str = ""
    publisher: str = ""
    stickers: tuple[WaSendStickerPackStickerInput, ...] = ()
    tray_icon: WaSendStickerPackTrayIcon | None = None
    cover_thumbnail: bytes | str | None = None
    context_info: WaSendContextInfo | None = None
    message_context_info: MessageDict | None = None
    proto_fields: Mapping[str, Any] | None = None


WaSendMediaMessage = (
    WaSendImageMessage
    | WaSendVideoMessage
    | WaSendPtvMessage
    | WaSendAudioMessage
    | WaSendDocumentMessage
    | WaSendStickerMessage
    | WaSendStickerPackMessage
)

WaSendTypedMessage = (
    WaSendTextMessage
    | WaSendReactionMessage
    | WaSendRevokeMessage
    | WaSendPinMessage
    | WaSendKeepMessage
    | WaSendPollMessage
    | WaSendPollVoteMessage
    | WaSendEventMessage
    | WaSendEventResponseMessage
    | WaSendMediaMessage
)

WaSendMessageContent = str | WaSendTypedMessage | MessageDict


@dataclass(frozen=True, slots=True)
class WaEncryptedMessageInput:
    """One encrypted payload plus its stanza addressing."""

    to: str = ""
    enc_type: Literal["msg", "pkmsg", "skmsg"] = "msg"
    ciphertext: bytes = b""
    device_identity: bytes | None = None
    addressing_mode: Literal["pn", "lid"] | None = None
    enc_count: int | None = None
    id: str | None = None
    type: str | None = None
    edit: str | None = None
    mediatype: str | None = None
    category: str | None = None
    push_priority: str | None = None
    participant: str | None = None
    device_fanout: str | None = None
    meta_node: BinaryNode | None = None
    privacy_token_node: BinaryNode | None = None


@dataclass(frozen=True, slots=True)
class WaSendReceiptInput:
    to: str = ""
    id: str = ""
    type: WaOutboundReceiptType | None = None
    participant: str | None = None
    recipient: str | None = None
    category: str | None = None
    from_: str | None = None
    t: str | None = None
    peer_participant_pn: str | None = None
    list_ids: tuple[str, ...] | None = None
    content: tuple[BinaryNode, ...] | None = None


@dataclass(frozen=True, slots=True)
class WaSendReceiptOptions:
    type: WaOutboundReceiptType | None = None
    participant: str | None = None
    recipient: str | None = None
    category: str | None = None
    from_: str | None = None
    t: str | None = None
    peer_participant_pn: str | None = None
    content: tuple[BinaryNode, ...] | None = None


@dataclass(frozen=True, slots=True)
class WaSendReceiptEventOptions:
    type: WaOutboundReceiptType | None = None
    recipient: str | None = None
    category: str | None = None
    from_: str | None = None
    t: str | None = None
    peer_participant_pn: str | None = None
    content: tuple[BinaryNode, ...] | None = None


__all__ = [
    "MediaInput",
    "WaEncryptedMessageInput",
    "WaMessageAckMetadata",
    "WaMessageBuildResult",
    "WaMessageKey",
    "WaMessagePublishOptions",
    "WaMessagePublishResult",
    "WaMessageRef",
    "WaMessageTargetInput",
    "WaMessageUploadInfo",
    "WaOutboundReceiptType",
    "WaSendAudioMessage",
    "WaSendDocumentMessage",
    "WaSendEditKey",
    "WaSendEventLocation",
    "WaSendEventMessage",
    "WaSendEventParent",
    "WaSendEventResponseMessage",
    "WaSendEventResponseType",
    "WaSendImageMessage",
    "WaSendKeepMessage",
    "WaSendMediaBase",
    "WaSendMediaMessage",
    "WaSendMessageContent",
    "WaSendPinMessage",
    "WaSendPollMessage",
    "WaSendPollOptionInput",
    "WaSendPollParent",
    "WaSendPollVoteMessage",
    "WaSendPtvMessage",
    "WaSendReactionMessage",
    "WaSendReceiptEventOptions",
    "WaSendReceiptInput",
    "WaSendReceiptOptions",
    "WaSendRevokeMessage",
    "WaSendStickerMessage",
    "WaSendStickerPackMessage",
    "WaSendStickerPackStickerInput",
    "WaSendStickerPackTrayIcon",
    "WaSendTextMessage",
    "WaSendTypedMessage",
    "WaSendVideoMessage",
]
