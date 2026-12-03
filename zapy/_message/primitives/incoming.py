"""Inbound message stanza handling (mirrors ``src/message/primitives/incoming.ts``).

Messages are plain ``dict`` trees (``MessageDict``); wire bytes are decoded
with :func:`proto_message_to_dict`. Event shapes mirror ``src/client/types.ts``;
they travel with the client layer (``zapy._client``) when it lands.
``SignalProtocol`` / ``SenderKeyManager`` are structural protocols over the
signal layer (``zapy._signal``).

TEMPORARY (sibling layers not yet ported): the ``WA_*`` tables and JID /
username helpers below are verbatim ports of ``src/protocol/message.ts``,
``src/protocol/jid.ts`` and ``src/protocol/username.ts``. They move to their
canonical modules (``zapy._protocol.*``) once those land; the call sites
already match the canonical shapes.
"""

from __future__ import annotations

import inspect

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

from zapy._infra.log import Logger
from zapy._message.context_info import (
    _long_to_number,
    pick_incoming_expiration_seconds,
    proto_message_to_dict,
)
from zapy._message.encode.content import MessageDict
from zapy._message.encode.device_sent import unwrap_device_sent_message
from zapy._message.encode.padding import unpad_pkcs7
from zapy._message.kinds.newsletter import (
    ProcessNewsletterMessageOptions,
    process_incoming_newsletter_message,
)
from zapy._message.primitives.ack import (
    build_delivery_receipt_node,
    build_message_ack_node,
    build_retry_receipt_node,
)
from zapy._proto import WAProto_pb2
from zapy._signal.types import SignalAddress
from zapy._transport.node.helpers import (
    decode_node_content_base64_or_bytes,
    find_node_child,
)
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int, to_error

# Verbatim ``src/protocol/message.ts``.
WA_MESSAGE_TAGS: dict[str, str] = {
    "MESSAGE": "message",
    "ENC": "enc",
    "RECEIPT": "receipt",
    "ACK": "ack",
    "ERROR": "error",
}

# Verbatim ``src/protocol/message.ts`` (rows used by the incoming path).
WA_MESSAGE_TYPES: dict[str, str] = {
    "MEDIA_NOTIFY": "medianotify",
}

# Verbatim ``src/protocol/defaults.ts`` server names used by the JID helpers.
_HOST_DOMAIN = "s.whatsapp.net"
_GROUP_SERVER = "g.us"
_BROADCAST_SERVER = "broadcast"
_BOT_SERVER = "bot"
_NEWSLETTER_SERVER = "newsletter"
_LID_SERVER = "lid"
_HOSTED_SERVER = "hosted"
_HOSTED_LID_SERVER = "hosted.lid"
_MAX_SAFE_INTEGER = 2**53 - 1


def _is_jid_type(jid: str, server: str) -> bool:
    return jid.endswith(f"@{server}")


def is_group_jid(jid: str) -> bool:
    """Whether the JID lives on the group server."""
    return _is_jid_type(jid, _GROUP_SERVER)


def is_broadcast_jid(jid: str) -> bool:
    """Whether the JID lives on the broadcast server."""
    return _is_jid_type(jid, _BROADCAST_SERVER)


def is_newsletter_jid(jid: str) -> bool:
    """Whether the JID lives on the newsletter server."""
    return _is_jid_type(jid, _NEWSLETTER_SERVER)


def is_group_or_broadcast_jid(jid: str) -> bool:
    """Whether the JID lives on the group or broadcast server."""
    return is_group_jid(jid) or is_broadcast_jid(jid)


def parse_signal_address_from_jid(jid: str) -> SignalAddress:
    """Parse a JID into a Signal-style address (device ``0`` when absent)."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    colon_index = jid.find(":")
    server = jid[at_index + 1 :]
    if colon_index == -1 or colon_index > at_index:
        return SignalAddress(user=jid[:at_index], device=0, server=server)
    if colon_index >= at_index - 1:
        raise ValueError(f"invalid jid device: {jid}")
    device = 0
    for pos in range(colon_index + 1, at_index):
        digit = ord(jid[pos]) - 48
        if digit < 0 or digit > 9:
            raise ValueError(f"invalid jid device: {jid}")
        device = device * 10 + digit
        if device > _MAX_SAFE_INTEGER:
            raise ValueError(f"invalid jid device: {jid}")
    return SignalAddress(user=jid[:colon_index], device=device, server=server)


def to_user_jid(jid: str) -> str:
    """Strip the ``:device`` segment, returning the bare ``user@server`` form."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    colon_index = jid.find(":")
    if colon_index == -1 or colon_index > at_index:
        return jid
    user = jid[:colon_index]
    if not jid[colon_index + 1 : at_index].isdigit():
        raise ValueError(f"invalid jid device: {jid}")
    return f"{user}@{jid[at_index + 1 :]}"


def _canonicalize_signal_server(server: str) -> str:
    if server == _HOSTED_SERVER:
        return _HOST_DOMAIN
    if server == _HOSTED_LID_SERVER:
        return _LID_SERVER
    return server


def is_own_account_jid(jid: str, me_jid: str | None, me_lid: str | None) -> bool:
    """Whether ``jid`` is the account's own user.

    Device-insensitive and hosted-aware.
    """
    address = parse_signal_address_from_jid(jid)
    candidate = (
        f"{address.user}@{_canonicalize_signal_server(address.server or _HOST_DOMAIN)}"
    )
    for me in (me_jid, me_lid):
        if not me:
            continue
        try:
            me_address = parse_signal_address_from_jid(me)
        except ValueError:
            continue
        me_user = _canonicalize_signal_server(me_address.server or _HOST_DOMAIN)
        if f"{me_address.user}@{me_user}" == candidate:
            return True
    return False


def canonicalize_own_account_jid(
    jid: str, me_jid: str | None, me_lid: str | None
) -> str:
    """Rewrite the account's own PN device JID to its LID equivalent."""
    if not me_jid or not me_lid:
        return jid
    try:
        address = parse_signal_address_from_jid(jid)
    except ValueError:
        return jid
    if (address.server or _HOST_DOMAIN) != _HOST_DOMAIN:
        return jid
    try:
        me_pn_user = parse_signal_address_from_jid(me_jid).user
        me_lid_user = parse_signal_address_from_jid(me_lid).user
    except ValueError:
        return jid
    if address.user != me_pn_user:
        return jid
    if address.device == 0:
        return f"{me_lid_user}@{_LID_SERVER}"
    return f"{me_lid_user}:{address.device}@{_LID_SERVER}"


def normalize_username(username: str) -> str:
    """Strip the display-only ``@`` prefix (verbatim ``src/protocol/username.ts``)."""
    return username[1:] if username[:1] == "@" else username


@dataclass(frozen=True, slots=True)
class WaIncomingMessageKey:
    """A received message's key: proto fields plus chat/sender addressing metadata."""

    remote_jid: str = ""
    id: str = ""
    from_me: bool = False
    is_group: bool = False
    is_broadcast: bool = False
    is_newsletter: bool = False
    sender_device: int = 0
    participant: str | None = None
    remote_jid_alt: str | None = None
    participant_alt: str | None = None
    sender_username: str | None = None
    recipient_jid: str | None = None
    recipient_alt: str | None = None
    recipient_username: str | None = None
    server_id: int | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingMessageEvent:
    raw_node: BinaryNode | None = None
    key: WaIncomingMessageKey | None = None
    stanza_type: str | None = None
    offline: bool = False
    timestamp_seconds: int | None = None
    expiration_seconds: int | None = None
    push_name: str | None = None
    message: MessageDict | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingProtocolMessageEvent(WaIncomingMessageEvent):
    protocol_message: MessageDict | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingDecryptedPayloadEvent:
    raw_node: BinaryNode | None = None
    stanza_id: str | None = None
    chat_jid: str | None = None
    stanza_type: str | None = None
    offline: bool = False
    enc_index: int = 0
    enc_type: str = ""
    plaintext: bytes = b""


@dataclass(frozen=True, slots=True)
class WaIncomingUnavailableMessageEvent:
    raw_node: BinaryNode | None = None
    key: WaIncomingMessageKey | None = None
    kind: str = "other"
    resend_requested: bool = False
    stanza_type: str | None = None
    offline: bool = False
    timestamp_seconds: int | None = None
    push_name: str | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingUnhandledStanzaEvent:
    raw_node: BinaryNode | None = None
    stanza_id: str | None = None
    chat_jid: str | None = None
    stanza_type: str | None = None
    offline: bool = False
    reason: str = ""


@dataclass(frozen=True, slots=True)
class WaRetryDecryptFailureContext:
    """Mirrors ``src/retry/types.ts`` until the retry layer lands."""

    message_node: BinaryNode | None = None
    stanza_id: str = ""
    from_: str = ""
    participant: str | None = None
    recipient: str | None = None
    t: str | None = None

    @property
    def sender_jid(self) -> str:
        """Sender JID alias (the coordinator reads ``sender_jid``)."""
        return self.from_

    @property
    def stanza_from(self) -> str:
        """Alias matching the coordinator-side context shape."""
        return self.from_


@dataclass(frozen=True, slots=True)
class SignalDecryptEnvelope:
    type: str = "msg"
    ciphertext: bytes = b""


class SignalProtocol(Protocol):
    """Structural protocol over ``zapy._signal`` session decryption."""

    async def decrypt_message(
        self, address: SignalAddress, envelope: SignalDecryptEnvelope
    ) -> bytes: ...


@dataclass(frozen=True, slots=True)
class GroupSenderKeyCiphertext:
    group_id: str = ""
    sender: SignalAddress | None = None
    ciphertext: bytes = b""


class SenderKeyManager(Protocol):
    """Structural protocol over ``zapy._signal`` sender-key decryption."""

    async def decrypt_group_message(
        self, payload: GroupSenderKeyCiphertext
    ) -> bytes: ...

    async def process_sender_key_distribution_payload(
        self, group_id: str, sender: SignalAddress, payload: bytes
    ) -> Any: ...


@dataclass(frozen=True, slots=True)
class WaIncomingMessageAckHandlerOptions:
    logger: Logger
    send_node: Callable[[BinaryNode], Awaitable[None]]
    get_me_jid: Callable[[], str | None] | None = None
    get_me_lid: Callable[[], str | None] | None = None
    signal_protocol: SignalProtocol | None = None
    sender_key_manager: SenderKeyManager | None = None
    on_decrypt_failure: (
        Callable[[WaRetryDecryptFailureContext, Any], Awaitable[bool]] | None
    ) = None
    request_placeholder_resend: (
        Callable[[WaRetryDecryptFailureContext], bool] | None
    ) = None
    emit_incoming_message: Callable[[WaIncomingMessageEvent], None] | None = None
    emit_newsletter_message_update: Callable[[Any], None] | None = None
    emit_unavailable_message: (
        Callable[[WaIncomingUnavailableMessageEvent], None] | None
    ) = None
    emit_unhandled_stanza: Callable[[WaIncomingUnhandledStanzaEvent], None] | None = (
        None
    )
    emit_decrypted_payload: (
        Callable[[Callable[[], WaIncomingDecryptedPayloadEvent]], None] | None
    ) = None


def _extract_message_identity_attrs(attrs: dict[str, str]) -> dict[str, Any]:
    raw_remote_jid_alt = attrs.get("sender_pn", attrs.get("sender_lid"))
    raw_participant_alt = attrs.get("participant_pn", attrs.get("participant_lid"))
    raw_recipient_alt = attrs.get("peer_recipient_pn", attrs.get("peer_recipient_lid"))
    raw_recipient = attrs.get("recipient")
    raw_sender_username = attrs.get("participant_username", attrs.get("username"))
    raw_recipient_username = attrs.get(
        "recipient_username", attrs.get("peer_recipient_username")
    )
    identity: dict[str, Any] = {}
    if raw_remote_jid_alt:
        identity["remote_jid_alt"] = to_user_jid(raw_remote_jid_alt)
    if raw_participant_alt:
        identity["participant_alt"] = to_user_jid(raw_participant_alt)
    if raw_sender_username is not None:
        identity["sender_username"] = normalize_username(raw_sender_username)
    if raw_recipient:
        identity["recipient_jid"] = to_user_jid(raw_recipient)
    if raw_recipient_alt:
        identity["recipient_alt"] = to_user_jid(raw_recipient_alt)
    if raw_recipient_username is not None:
        identity["recipient_username"] = normalize_username(raw_recipient_username)
    return identity


def _promote_recipient_addressing(identity: dict[str, Any]) -> dict[str, Any]:
    promoted: dict[str, Any] = {}
    if identity.get("recipient_alt") is not None:
        promoted["remote_jid_alt"] = identity["recipient_alt"]
    if identity.get("recipient_username") is not None:
        promoted["recipient_username"] = identity["recipient_username"]
    return promoted


def _split_sender(sender_jid: str | None) -> dict[str, Any] | None:
    """Split a sender JID into the ``user_jid``/``device`` pair key building needs."""
    if not sender_jid:
        return None
    try:
        address = parse_signal_address_from_jid(sender_jid)
    except ValueError:
        return None
    return {"user_jid": f"{address.user}@{address.server}", "device": address.device}


def _build_incoming_message_key(
    node: BinaryNode,
    sender: dict[str, Any] | None,
    options: WaIncomingMessageAckHandlerOptions,
    destination_jid: str | None = None,
) -> tuple[WaIncomingMessageKey, str | None]:
    from_attr = node.attrs.get("from")
    from_user_jid = to_user_jid(from_attr) if from_attr else None
    is_group = is_group_jid(from_user_jid) if from_user_jid else False
    is_broadcast = is_broadcast_jid(from_user_jid) if from_user_jid else False
    from_me = (
        is_own_account_jid(
            sender["user_jid"],
            options.get_me_jid() if options.get_me_jid else None,
            options.get_me_lid() if options.get_me_lid else None,
        )
        if sender
        else False
    )
    is_self_sent_direct = from_me and not is_group and not is_broadcast
    self_sent_chat = (
        node.attrs.get("recipient", destination_jid) if is_self_sent_direct else None
    )
    chat_jid = to_user_jid(self_sent_chat) if self_sent_chat else from_user_jid
    identity = _extract_message_identity_attrs(node.attrs)
    push_name = node.attrs.get("notify")
    key_identity = (
        _promote_recipient_addressing(identity) if is_self_sent_direct else identity
    )
    participant: str | None = (
        sender["user_jid"] if ((is_group or is_broadcast) and sender) else None
    )
    return (
        WaIncomingMessageKey(
            remote_jid=chat_jid if chat_jid is not None else "",
            id=node.attrs.get("id", ""),
            from_me=from_me,
            is_group=is_group,
            is_broadcast=is_broadcast,
            is_newsletter=False,
            sender_device=sender["device"] if sender else 0,
            participant=participant,
            **key_identity,
        ),
        push_name,
    )


def _pick_next_retry_count(node: BinaryNode) -> int:
    retry_node = find_node_child(node, "retry")
    parsed = parse_optional_int(retry_node.attrs.get("count") if retry_node else None)
    if not parsed or parsed < 1:
        return 1
    return parsed + 1


def _build_incoming_event_raw_node(node: BinaryNode) -> BinaryNode:
    content = node.content
    if not isinstance(content, list) or len(content) == 0:
        return node
    children: list[BinaryNode] | None = None
    for index, child in enumerate(content):
        should_redact = child.tag == WA_MESSAGE_TAGS["ENC"] and isinstance(
            child.content, (bytes, bytearray, str)
        )
        if not should_redact:
            if children is not None:
                children.append(child)
            continue
        if children is None:
            children = list(content[:index])
        children.append(BinaryNode(tag=child.tag, attrs=dict(child.attrs)))
    if children is None:
        return node
    return BinaryNode(tag=node.tag, attrs=dict(node.attrs), content=children)


def resolve_web_message_info_author(
    web_message_info: MessageDict,
    me_jid: str | None = None,
    thread_jid: str | None = None,
) -> str | None:
    """Resolve the author of a ``WebMessageInfo`` (history-sync participant rules)."""
    key = web_message_info.get("key")
    key = key if isinstance(key, dict) else {}
    chat_jid = thread_jid if thread_jid is not None else key.get("remoteJid")
    is_group_or_broadcast = (
        (is_group_jid(chat_jid) or is_broadcast_jid(chat_jid)) if chat_jid else False
    )
    raw_self_author = web_message_info.get("originalSelfAuthorUserJidString", me_jid)
    self_author = (
        to_user_jid(raw_self_author)
        if key.get("fromMe") is True and is_group_or_broadcast and raw_self_author
        else None
    )
    return web_message_info.get("participant") or key.get("participant") or self_author


def build_recovered_incoming_event(
    web_message_info: MessageDict, me_jid: str | None = None
) -> WaIncomingMessageEvent:
    """Rebuild a ``message`` event from a recovered ``WebMessageInfo``."""
    key = web_message_info.get("key")
    key = key if isinstance(key, dict) else {}
    chat_jid = key.get("remoteJid")
    from_me = key.get("fromMe") is True
    is_group = is_group_jid(chat_jid) if chat_jid else False
    is_broadcast = is_broadcast_jid(chat_jid) if chat_jid else False
    participant = resolve_web_message_info_author(web_message_info, me_jid)
    push_name = web_message_info.get("pushName")
    raw_sender = None
    if not from_me:
        raw_sender = participant if (is_group or is_broadcast) else chat_jid
    sender_device = 0
    if raw_sender:
        try:
            sender_device = parse_signal_address_from_jid(raw_sender).device
        except ValueError:
            sender_device = 0
    timestamp = web_message_info.get("messageTimestamp")
    timestamp_seconds = _long_to_number(timestamp) if timestamp is not None else None
    stanza_id = key.get("id")
    message = web_message_info.get("message")
    message = dict(message) if isinstance(message, dict) else None
    expiration_seconds = pick_incoming_expiration_seconds(message)
    raw_attrs: dict[str, str] = {}
    if stanza_id is not None:
        raw_attrs["id"] = stanza_id
    if chat_jid is not None:
        raw_attrs["from"] = chat_jid
    if participant is not None:
        raw_attrs["participant"] = participant
    if push_name is not None:
        raw_attrs["notify"] = push_name
    return WaIncomingMessageEvent(
        raw_node=BinaryNode(tag=WA_MESSAGE_TAGS["MESSAGE"], attrs=raw_attrs),
        key=WaIncomingMessageKey(
            remote_jid=chat_jid if chat_jid is not None else "",
            id=stanza_id if stanza_id is not None else "",
            from_me=from_me,
            is_group=is_group,
            is_broadcast=is_broadcast,
            is_newsletter=False,
            participant=participant,
            sender_device=sender_device,
        ),
        timestamp_seconds=timestamp_seconds,
        expiration_seconds=expiration_seconds,
        push_name=push_name,
        message=message,
    )


def _pick_sender_key_distribution_payload(
    message: MessageDict,
) -> tuple[str, bytes] | None:
    direct = _pick_direct_sender_key_distribution_payload(message)
    if direct is not None:
        return direct
    device_sent = message.get("deviceSentMessage")
    nested = device_sent.get("message") if isinstance(device_sent, dict) else None
    if isinstance(nested, dict):
        return _pick_sender_key_distribution_payload(nested)
    return None


def _pick_direct_sender_key_distribution_payload(
    message: MessageDict,
) -> tuple[str, bytes] | None:
    for name in (
        "senderKeyDistributionMessage",
        "fastRatchetKeySenderKeyDistributionMessage",
    ):
        distribution = message.get(name)
        if not isinstance(distribution, dict):
            continue
        group_id = distribution.get("groupId")
        payload = distribution.get("axolotlSenderKeyDistributionMessage")
        if group_id and isinstance(payload, (bytes, bytearray)):
            return group_id, bytes(payload)
    return None


def _should_emit_incoming_message(message: MessageDict) -> bool:
    if _pick_direct_sender_key_distribution_payload(message) is None:
        return True
    for name, value in message.items():
        if name in (
            "senderKeyDistributionMessage",
            "fastRatchetKeySenderKeyDistributionMessage",
            "messageContextInfo",
            "$$unknownFieldCount",
        ):
            continue
        if value is None:
            continue
        return True
    return False


async def _send_retry_receipt_for_decrypt_failure(
    node: BinaryNode,
    options: WaIncomingMessageAckHandlerOptions,
    error: Any,
    enc_type: str,
) -> bool:
    stanza_id = node.attrs.get("id")
    from_jid = node.attrs.get("from")
    if not stanza_id or not from_jid:
        return False
    retry_context = WaRetryDecryptFailureContext(
        message_node=node,
        stanza_id=stanza_id,
        from_=from_jid,
        participant=node.attrs.get("participant"),
        recipient=node.attrs.get("recipient"),
        t=node.attrs.get("t"),
    )
    if options.on_decrypt_failure is not None:
        return await options.on_decrypt_failure(retry_context, error)
    retry_receipt = build_retry_receipt_node(
        node, id=stanza_id, to=from_jid, retry_count=_pick_next_retry_count(node)
    )
    try:
        await options.send_node(retry_receipt)
        options.logger.trace(
            "sent retry receipt for undecryptable incoming message",
            {
                "id": stanza_id,
                "to": from_jid,
                "participant": retry_receipt.attrs.get("participant"),
                "encType": enc_type,
            },
        )
        return True
    except Exception as retry_error:
        options.logger.warn(
            "failed to send retry receipt for incoming message",
            {
                "id": stanza_id,
                "from": from_jid,
                "participant": node.attrs.get("participant"),
                "encType": enc_type,
                "message": str(to_error(retry_error)),
            },
        )
        return False


async def _process_msmsg_enc_node(
    node: BinaryNode,
    enc_node: BinaryNode,
    sender_jid: str | None,
    options: WaIncomingMessageAckHandlerOptions,
) -> tuple[bool, str, Any]:
    try:
        payload = decode_node_content_base64_or_bytes(enc_node.content, "message.enc")
        decoded = WAProto_pb2.MessageSecretMessage.FromString(payload)
        if (
            not decoded.HasField("encIv")
            or not decoded.encIv
            or not decoded.HasField("encPayload")
            or not decoded.encPayload
        ):
            options.logger.warn(
                "msmsg payload missing encIv/encPayload",
                {"id": node.attrs.get("id"), "from": node.attrs.get("from")},
            )
            await _emit_unhandled(node, options, "message.msmsg.missing_payload")
            return False, "msmsg", None
        inner: MessageDict = {
            "secretEncryptedMessage": {
                "encIv": bytes(decoded.encIv),
                "encPayload": bytes(decoded.encPayload),
            }
        }
        key, push_name = _build_incoming_message_key(
            node, _split_sender(sender_jid), options
        )
        if options.emit_incoming_message is not None:
            await _await_if_needed(
                options.emit_incoming_message(
                    WaIncomingMessageEvent(
                        raw_node=_build_incoming_event_raw_node(node),
                        key=key,
                        stanza_type=node.attrs.get("type"),
                        offline="offline" in node.attrs,
                        timestamp_seconds=parse_optional_int(node.attrs.get("t")),
                        push_name=push_name,
                        message=inner,
                    )
                )
            )
        return True, "msmsg", None
    except Exception as error:
        options.logger.warn(
            "failed to decode msmsg payload",
            {
                "id": node.attrs.get("id"),
                "from": node.attrs.get("from"),
                "message": str(to_error(error)),
            },
        )
        await _emit_unhandled(node, options, "message.msmsg.decode_failed")
        return False, "msmsg", error


async def _await_if_needed(value: Any) -> None:
    """Await ``value`` when awaitable (sync-or-async callback bridge)."""
    if inspect.isawaitable(value):
        await value


async def _emit_unhandled(
    node: BinaryNode, options: WaIncomingMessageAckHandlerOptions, reason: str
) -> None:
    if options.emit_unhandled_stanza is not None:
        await _await_if_needed(
            options.emit_unhandled_stanza(
                WaIncomingUnhandledStanzaEvent(
                    raw_node=_build_incoming_event_raw_node(node),
                    stanza_id=node.attrs.get("id"),
                    chat_jid=node.attrs.get("from"),
                    stanza_type=node.attrs.get("type"),
                    offline="offline" in node.attrs,
                    reason=reason,
                )
            )
        )


async def _emit_decrypted_payload(
    node: BinaryNode,
    options: WaIncomingMessageAckHandlerOptions,
    enc_index: int,
    enc_type: str,
    plaintext: bytes,
) -> None:
    if options.emit_decrypted_payload is None:
        return
    try:
        await _await_if_needed(
            options.emit_decrypted_payload(
                lambda: WaIncomingDecryptedPayloadEvent(
                    raw_node=_build_incoming_event_raw_node(node),
                    stanza_id=node.attrs.get("id"),
                    chat_jid=node.attrs.get("from"),
                    stanza_type=node.attrs.get("type"),
                    offline="offline" in node.attrs,
                    enc_index=enc_index,
                    enc_type=enc_type,
                    plaintext=bytes(plaintext),
                )
            )
        )
    except Exception as error:
        options.logger.warn(
            "decrypted payload observer threw",
            {
                "id": node.attrs.get("id"),
                "encType": enc_type,
                "message": str(to_error(error)),
            },
        )


async def _decrypt_and_process_enc_node(
    node: BinaryNode,
    enc_node: BinaryNode,
    enc_type: str,
    enc_index: int,
    sender_jid: str,
    options: WaIncomingMessageAckHandlerOptions,
    decrypt: Callable[[bytes, SignalAddress], Awaitable[bytes]],
) -> tuple[bool, str, Any]:
    log_context = {
        "id": node.attrs.get("id"),
        "from": node.attrs.get("from"),
        "participant": node.attrs.get("participant"),
    }
    try:
        sender_address = parse_signal_address_from_jid(sender_jid)
        decrypted_payload = await decrypt(
            decode_node_content_base64_or_bytes(enc_node.content, "message.enc"),
            sender_address,
        )
        unpadded = unpad_pkcs7(decrypted_payload)
        await _emit_decrypted_payload(
            node, options, enc_index, enc_type, bytes(unpadded)
        )
        decoded_message = proto_message_to_dict(
            WAProto_pb2.Message.FromString(bytes(unpadded))
        )
        unwrapped = unwrap_device_sent_message(decoded_message)
        message = unwrapped if unwrapped is not None else decoded_message
        sender_key_distribution = _pick_sender_key_distribution_payload(message)
        if (
            sender_key_distribution is not None
            and options.sender_key_manager is not None
        ):
            group_id, payload_bytes = sender_key_distribution
            try:
                await (
                    options.sender_key_manager.process_sender_key_distribution_payload(
                        group_id,
                        sender_address,
                        payload_bytes,
                    )
                )
                options.logger.trace(
                    "processed incoming sender key distribution",
                    {**log_context, "groupId": group_id},
                )
            except Exception as error:
                options.logger.warn(
                    "failed to process incoming sender key distribution",
                    {
                        **log_context,
                        "groupId": group_id,
                        "message": str(to_error(error)),
                    },
                )
        if _should_emit_incoming_message(message):
            sender_info = {
                "user_jid": f"{sender_address.user}@{sender_address.server}",
                "device": sender_address.device,
            }
            device_sent = decoded_message.get("deviceSentMessage")
            raw_destination = (
                device_sent.get("destinationJid")
                if isinstance(device_sent, dict)
                else None
            )
            destination = raw_destination if isinstance(raw_destination, str) else None
            key, push_name = _build_incoming_message_key(
                node, sender_info, options, destination
            )
            expiration_seconds = pick_incoming_expiration_seconds(message)
            if options.emit_incoming_message is not None:
                await _await_if_needed(
                    options.emit_incoming_message(
                        WaIncomingMessageEvent(
                            raw_node=_build_incoming_event_raw_node(node),
                            key=key,
                            stanza_type=node.attrs.get("type"),
                            offline="offline" in node.attrs,
                            timestamp_seconds=parse_optional_int(node.attrs.get("t")),
                            expiration_seconds=expiration_seconds,
                            push_name=push_name,
                            message=message,
                        )
                    )
                )
        return True, enc_type, None
    except Exception as error:
        options.logger.warn(
            "failed to decrypt incoming message",
            {**log_context, "encType": enc_type, "message": str(to_error(error))},
        )
        await _emit_unhandled(node, options, f"message.decrypt_failed.{enc_type}")
        return False, enc_type, error


def resolve_unavailable_message_kind(node: BinaryNode) -> str | None:
    """Classify a stanza carrying ``<unavailable/>`` (``None`` when absent)."""
    unavailable = find_node_child(node, "unavailable")
    if unavailable is None:
        return None
    if find_node_child(node, "bot") is not None:
        return "bot"
    if unavailable.attrs.get("hosted") == "true":
        return "hosted"
    unavailable_type = unavailable.attrs.get("type")
    if unavailable_type in ("view_once", "sender_drop"):
        return unavailable_type
    return "other"


async def handle_incoming_message_ack(
    node: BinaryNode, options: WaIncomingMessageAckHandlerOptions
) -> bool:
    """Ack/receipt path for one inbound ``<message>`` stanza."""
    if node.tag != WA_MESSAGE_TAGS["MESSAGE"]:
        return False
    from_jid = node.attrs.get("from")
    if from_jid and is_newsletter_jid(from_jid):
        return await _handle_incoming_newsletter_message(node, options)

    should_send_standard_receipt = True
    content = node.content
    if isinstance(content, list) and len(content) > 0:
        sender_jid = node.attrs.get("participant", node.attrs.get("from"))
        has_successful_decrypt = False
        first_decrypt_failure: tuple[bool, str, Any] | None = None
        skmsg_failure: tuple[bool, str, Any] | None = None
        enc_count = 0
        first_enc_type: str | None = None
        for child in content:
            if child.tag != WA_MESSAGE_TAGS["ENC"]:
                continue
            enc_count += 1
            if first_enc_type is None:
                first_enc_type = child.attrs.get("type")
            result: tuple[bool, str, Any] | None = None
            child_type = child.attrs.get("type")
            if child_type == "skmsg":
                if (
                    not sender_jid
                    or not node.attrs.get("from")
                    or options.sender_key_manager is None
                ):
                    await _emit_unhandled(
                        node, options, "message.skmsg.missing_group_context"
                    )
                    continue
                group_id = node.attrs.get("from", "")
                manager = options.sender_key_manager
                sender_value = sender_jid

                async def decrypt_group(
                    ciphertext: bytes, sender_address: SignalAddress
                ) -> bytes:
                    return await manager.decrypt_group_message(
                        GroupSenderKeyCiphertext(
                            group_id=group_id,
                            sender=sender_address,
                            ciphertext=ciphertext,
                        )
                    )

                result = await _decrypt_and_process_enc_node(
                    node,
                    child,
                    "skmsg",
                    enc_count - 1,
                    sender_value,
                    options,
                    decrypt_group,
                )
            elif child_type in ("msg", "pkmsg"):
                if not sender_jid or options.signal_protocol is None:
                    continue
                enc_type_value = child_type
                protocol = options.signal_protocol
                sender_value = sender_jid

                async def decrypt_pairwise(
                    ciphertext: bytes, sender_address: SignalAddress
                ) -> bytes:
                    session_jid = canonicalize_own_account_jid(
                        sender_value,
                        options.get_me_jid() if options.get_me_jid else None,
                        options.get_me_lid() if options.get_me_lid else None,
                    )
                    if session_jid == sender_value:
                        address = sender_address
                    else:
                        address = parse_signal_address_from_jid(session_jid)
                    return await protocol.decrypt_message(
                        address,
                        SignalDecryptEnvelope(
                            type=enc_type_value, ciphertext=ciphertext
                        ),
                    )

                result = await _decrypt_and_process_enc_node(
                    node,
                    child,
                    enc_type_value,
                    enc_count - 1,
                    sender_value,
                    options,
                    decrypt_pairwise,
                )
            elif child_type == "msmsg":
                result = await _process_msmsg_enc_node(node, child, sender_jid, options)
            else:
                continue
            if result[0]:
                has_successful_decrypt = True
            else:
                if first_decrypt_failure is None:
                    first_decrypt_failure = result
                if child.attrs.get("type") == "skmsg" and skmsg_failure is None:
                    skmsg_failure = result
        if enc_count > 1 and first_enc_type == "skmsg":
            options.logger.warn(
                "incoming message enc order is unexpected: skmsg first",
                {
                    "id": node.attrs.get("id"),
                    "from": node.attrs.get("from"),
                    "participant": node.attrs.get("participant"),
                    "encCount": enc_count,
                },
            )
        decrypt_failure = (
            skmsg_failure if skmsg_failure is not None else first_decrypt_failure
        )
        if decrypt_failure is not None and (
            not has_successful_decrypt or skmsg_failure is not None
        ):
            await _send_retry_receipt_for_decrypt_failure(
                node, options, decrypt_failure[2], decrypt_failure[1]
            )
            should_send_standard_receipt = False

    stanza_id = node.attrs.get("id")
    if not stanza_id or not from_jid:
        options.logger.warn(
            "incoming message missing required attrs for ack/receipt",
            {
                "hasId": bool(stanza_id),
                "hasFrom": bool(from_jid),
                "type": node.attrs.get("type"),
            },
        )
        return True

    if node.attrs.get("type") == WA_MESSAGE_TYPES["MEDIA_NOTIFY"]:
        ack_node = build_message_ack_node(
            node,
            id=stanza_id,
            to=from_jid,
            from_=options.get_me_jid() if options.get_me_jid else None,
        )
        options.logger.trace(
            "sending inbound message ack",
            {
                "id": stanza_id,
                "to": from_jid,
                "type": ack_node.attrs.get("type"),
                "participant": ack_node.attrs.get("participant"),
            },
        )
        await options.send_node(ack_node)
        return True

    kind = resolve_unavailable_message_kind(node)
    if kind is not None:
        sender_jid = node.attrs.get("participant", node.attrs.get("from"))
        key, push_name = _build_incoming_message_key(
            node, _split_sender(sender_jid), options
        )
        request_resend = options.request_placeholder_resend
        resend_requested = (
            request_resend(
                WaRetryDecryptFailureContext(
                    message_node=node,
                    stanza_id=stanza_id,
                    from_=from_jid,
                    participant=node.attrs.get("participant"),
                    recipient=node.attrs.get("recipient"),
                    t=node.attrs.get("t"),
                )
            )
            is True
            if request_resend is not None
            else False
        )
        if options.emit_unavailable_message is not None:
            await _await_if_needed(
                options.emit_unavailable_message(
                    WaIncomingUnavailableMessageEvent(
                        raw_node=_build_incoming_event_raw_node(node),
                        key=key,
                        kind=kind,
                        resend_requested=resend_requested,
                        stanza_type=node.attrs.get("type"),
                        offline="offline" in node.attrs,
                        timestamp_seconds=parse_optional_int(node.attrs.get("t")),
                        push_name=push_name,
                    )
                )
            )
        ack_node = build_message_ack_node(
            node,
            id=stanza_id,
            to=from_jid,
            from_=options.get_me_jid() if options.get_me_jid else None,
        )
        options.logger.trace(
            "acking unavailable incoming message",
            {
                "id": stanza_id,
                "to": from_jid,
                "type": ack_node.attrs.get("type"),
                "participant": ack_node.attrs.get("participant"),
                "unavailableKind": kind,
                "resendRequested": resend_requested,
            },
        )
        await options.send_node(ack_node)
        return True

    if not should_send_standard_receipt:
        return True

    receipt_node = build_delivery_receipt_node(node, id=stanza_id, to=from_jid)
    options.logger.trace(
        "sending inbound message receipt",
        {
            "id": stanza_id,
            "to": from_jid,
            "type": receipt_node.attrs.get("type"),
            "participant": receipt_node.attrs.get("participant"),
        },
    )
    await options.send_node(receipt_node)
    return True


async def _handle_incoming_newsletter_message(
    node: BinaryNode, options: WaIncomingMessageAckHandlerOptions
) -> bool:
    # The newsletter plaintext path emits through the same callback (the key
    # shapes match ``src/client/types.ts``); the ignore covers the nominal
    # dataclass difference.
    process_incoming_newsletter_message(
        node,
        ProcessNewsletterMessageOptions(
            logger=options.logger,
            # The newsletter plaintext path emits through the same callback;
            # both event shapes mirror ``src/client/types.ts`` field-for-field.
            emit_incoming_message=options.emit_incoming_message,  # type: ignore[arg-type]
            emit_newsletter_message_update=options.emit_newsletter_message_update,
            emit_unhandled_stanza=options.emit_unhandled_stanza,  # type: ignore[arg-type]
        ),
    )
    stanza_id = node.attrs.get("id")
    from_jid = node.attrs.get("from")
    if not stanza_id or not from_jid:
        options.logger.warn(
            "incoming newsletter message missing required attrs for ack",
            {
                "hasId": bool(stanza_id),
                "hasFrom": bool(from_jid),
                "type": node.attrs.get("type"),
            },
        )
        return True
    ack_node = build_message_ack_node(node, id=stanza_id, to=from_jid)
    options.logger.trace(
        "sending inbound newsletter message ack",
        {"id": stanza_id, "to": from_jid, "type": ack_node.attrs.get("type")},
    )
    await options.send_node(ack_node)
    return True
