"""Public event dataclasses for ``zapy``.

Thin friendly wrappers mapped from the low-level coordinator payloads in
:mod:`zapy._client.types` (``WaIncomingMessageEvent``,
``WaIncomingReceiptEvent``, connection dicts, ``auth_qr`` dicts, ...).
Protocol behavior is never reimplemented here, only reshaped.

Example:
    ```python
    from zapy import Client

    client = Client()

    @client.on("message")
    async def on_message(msg):
        print(msg.text, msg.sender, msg.chat)
    ```
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from zapy._protocol import jid as _jid

__all__ = [
    "Message",
    "Receipt",
    "ConnectionUpdate",
    "QrUpdate",
    "PairingCode",
    "Paired",
    "Disconnected",
    "GroupUpdate",
    "PresenceUpdate",
    "ChatStateUpdate",
    "CallUpdate",
    "message_from_incoming",
    "receipt_from_incoming",
    "connection_from_payload",
    "disconnected_from_payload",
    "qr_from_payload",
    "pairing_code_from_payload",
    "paired_from_payload",
    "extract_text",
    "extract_media",
]


def _field(obj: Any, name: str, default: Any = None) -> Any:
    """Read ``name`` from an attribute object or a mapping."""
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _text_of_mapping(raw: Mapping[str, Any]) -> str | None:
    """Find displayable text inside a proto-like message mapping."""
    conversation = raw.get("conversation")
    if isinstance(conversation, str):
        return conversation
    extended = raw.get("extendedTextMessage")
    if isinstance(extended, Mapping):
        text = extended.get("text")
        if isinstance(text, str):
            return text
    for key in ("imageMessage", "videoMessage", "documentMessage", "audioMessage"):
        sub = raw.get(key)
        if isinstance(sub, Mapping):
            caption = sub.get("caption")
            if isinstance(caption, str):
                return caption
    for key in ("ephemeralMessage", "viewOnceMessage", "viewOnceMessageV2"):
        sub = raw.get(key)
        if isinstance(sub, Mapping):
            inner = sub.get("message")
            if isinstance(inner, Mapping):
                text = _text_of_mapping(inner)
                if text is not None:
                    return text
    return None


def extract_text(raw: Any) -> str | None:
    """Best-effort display text for a message payload, or ``None``.

    Accepts message mappings (``MessageDict``) and protobuf ``Message``
    objects; anything else yields ``None``.

    Example:
        ```python
        from zapy import events

        events.extract_text({"conversation": "ping"})  # "ping"
        ```
    """
    if raw is None:
        return None
    if isinstance(raw, Mapping):
        return _text_of_mapping(raw)
    get_text = getattr(raw, "conversation", None)
    if isinstance(get_text, str) and get_text:
        return get_text
    has_field = getattr(raw, "HasField", None)
    if callable(has_field):
        for wrapper in ("ephemeralMessage", "viewOnceMessage", "viewOnceMessageV2"):
            try:
                if raw.HasField(wrapper):
                    return extract_text(getattr(raw, wrapper).message)
            except Exception:
                continue
        for name in ("extendedTextMessage",):
            try:
                if raw.HasField(name):
                    text = getattr(getattr(raw, name), "text", None)
                    return text if isinstance(text, str) else None
            except Exception:
                continue
    return None


_MEDIA_MESSAGE_KEYS = (
    "imageMessage",
    "videoMessage",
    "audioMessage",
    "documentMessage",
    "stickerMessage",
    "ptvMessage",
)


def extract_media(raw: Any) -> Any | None:
    """Return the media sub-message inside ``raw``, or ``None``.

    Accepts message mappings and protobuf ``Message`` objects.

    Example:
        ```python
        from zapy import events

        events.extract_media({"imageMessage": {"caption": "hi"}})
        # {"caption": "hi"}
        ```
    """
    if raw is None:
        return None
    if isinstance(raw, Mapping):
        for key in _MEDIA_MESSAGE_KEYS:
            sub = raw.get(key)
            if sub is not None:
                return sub
        return None
    has_field = getattr(raw, "HasField", None)
    if callable(has_field):
        for key in _MEDIA_MESSAGE_KEYS:
            try:
                if raw.HasField(key):
                    return getattr(raw, key)
            except Exception:
                continue
    return None


@dataclass(frozen=True, slots=True)
class Message:
    """An inbound chat message with reply/react/download conveniences.

    ``raw`` is the full message payload (mapping or protobuf); ``media``
    is the media sub-message or ``None``. The async helpers need the
    message attached to a :class:`zapy.client.Client` (automatic for
    handler payloads); otherwise they raise :class:`zapy.errors.ZapyError`.

    Example:
        ```python
        @client.on("message")
        async def on_message(msg):
            if msg.text == "ping":
                await msg.reply("pong")
        ```
    """

    text: str | None = None
    sender: str = ""
    chat: str = ""
    is_group: bool = False
    from_me: bool = False
    id: str = ""
    timestamp: int | None = None
    raw: Any = None
    media: Any | None = None
    push_name: str | None = None
    _client: Any = field(default=None, repr=False, compare=False)
    _incoming: Any = field(default=None, repr=False, compare=False)

    async def reply(self, text: str) -> str:
        """Reply to this message (quotes it); resolves with the new id.

        Example:
            ```python
            await msg.reply("pong")
            ```
        """
        client = self._require_client("reply")
        result: str = await client.send_text(self.chat, text, quote=self._incoming)
        return result

    async def react(self, emoji: str) -> str:
        """React to this message (``""`` removes); resolves with the new id.

        Example:
            ```python
            await msg.react("👍")
            ```
        """
        client = self._require_client("react")
        result: str = await client.send_reaction(self.chat, emoji, self.id)
        return result

    async def download(self) -> bytes:
        """Download and decrypt this message's media.

        Example:
            ```python
            data = await msg.download()
            ```
        """
        client = self._require_client("download")
        data: bytes = await client.download_media(self)
        return data

    def _require_client(self, action: str) -> Any:
        """Return the bound client or raise a helpful error."""
        if self._client is None:
            from zapy.errors import ZapyError

            raise ZapyError(
                f"cannot {action}: this Message is not attached to a Client "
                "(messages received through Client handlers are attached)"
            )
        return self._client


def message_from_incoming(event: Any, client: Any = None) -> Message:
    """Map a ``WaIncomingMessageEvent`` (or mapping) to a :class:`Message`.

    Example:
        ```python
        from zapy import events

        msg = events.message_from_incoming(incoming)
        ```
    """
    key = _field(event, "key")
    remote_jid = str(_field(key, "remote_jid", "") or "")
    participant = _field(key, "participant")
    sender = str(participant or remote_jid)
    is_group = bool(_field(key, "is_group", False) or _jid.is_group_jid(remote_jid))
    raw = _field(event, "message")
    message_id = _field(key, "id") or _field(event, "stanza_id") or ""
    return Message(
        text=extract_text(raw),
        sender=sender,
        chat=remote_jid,
        is_group=is_group,
        from_me=bool(_field(key, "from_me", False)),
        id=str(message_id),
        timestamp=_field(event, "timestamp_seconds"),
        raw=raw,
        media=extract_media(raw),
        push_name=_field(event, "push_name"),
        _client=client,
        _incoming=event,
    )


@dataclass(frozen=True, slots=True)
class Receipt:
    """Delivery/read/played receipts for outbound messages.

    Example:
        ```python
        @client.on("receipt")
        async def on_receipt(receipt):
            print(receipt.ids, receipt.status)
        ```
    """

    ids: tuple[str, ...] = ()
    chat: str = ""
    sender: str | None = None
    status: str = "delivered"
    timestamp: int | None = None
    raw: Any = None


def receipt_from_incoming(event: Any) -> Receipt:
    """Map a ``WaIncomingReceiptEvent`` (or mapping) to a :class:`Receipt`.

    Example:
        ```python
        from zapy import events

        receipt = events.receipt_from_incoming(incoming)
        ```
    """
    ids = _field(event, "message_ids", ()) or ()
    chat = str(_field(event, "chat_jid", "") or "")
    sender = _field(event, "participant_jid")
    return Receipt(
        ids=tuple(str(item) for item in ids),
        chat=chat,
        sender=str(sender) if sender is not None else None,
        status=str(_field(event, "status", "delivered")),
        timestamp=_field(event, "timestamp_seconds"),
        raw=event,
    )


@dataclass(frozen=True, slots=True)
class ConnectionUpdate:
    """Connection lifecycle update (open / close / connecting).

    Example:
        ```python
        @client.on("connection")
        async def on_connection(update):
            print(update.status, update.reason)
        ```
    """

    status: str = ""
    reason: str | None = None
    code: int | None = None
    is_logged_out: bool = False
    is_new_login: bool = False
    raw: Any = None


def connection_from_payload(payload: Any) -> ConnectionUpdate:
    """Map a ``connection`` event payload to a :class:`ConnectionUpdate`.

    Example:
        ```python
        from zapy import events

        update = events.connection_from_payload({"status": "open"})
        ```
    """
    code = _field(payload, "code")
    return ConnectionUpdate(
        status=str(_field(payload, "status", "") or ""),
        reason=_field(payload, "reason"),
        code=int(code) if isinstance(code, (int, float)) else None,
        is_logged_out=bool(_field(payload, "is_logout", False)),
        is_new_login=bool(_field(payload, "is_new_login", False)),
        raw=payload,
    )


@dataclass(frozen=True, slots=True)
class Disconnected:
    """The transport closed; ``reason`` says why (see ``ConnectionUpdate``).

    Example:
        ```python
        @client.on("disconnected")
        async def on_disconnected(event):
            print("closed:", event.reason)
        ```
    """

    reason: str | None = None
    code: int | None = None
    is_logged_out: bool = False
    raw: Any = None


def disconnected_from_payload(payload: Any) -> Disconnected:
    """Map a closing ``connection`` payload to a :class:`Disconnected`.

    Example:
        ```python
        from zapy import events

        event = events.disconnected_from_payload({"reason": "closed"})
        ```
    """
    code = _field(payload, "code")
    return Disconnected(
        reason=_field(payload, "reason"),
        code=int(code) if isinstance(code, (int, float)) else None,
        is_logged_out=bool(_field(payload, "is_logout", False)),
        raw=payload,
    )


@dataclass(frozen=True, slots=True)
class QrUpdate:
    """A fresh QR payload to scan with the phone (``auth_qr``).

    Example:
        ```python
        @client.on("qr")
        async def on_qr(update):
            print(update.qr)
        ```
    """

    qr: str = ""
    ttl_ms: float | None = None
    raw: Any = None


def qr_from_payload(payload: Any) -> QrUpdate:
    """Map an ``auth_qr`` payload (or bare string) to a :class:`QrUpdate`.

    Example:
        ```python
        from zapy import events

        update = events.qr_from_payload({"qr": "2,..."})
        ```
    """
    if isinstance(payload, str):
        return QrUpdate(qr=payload, raw=payload)
    ttl = _field(payload, "ttl_ms")
    return QrUpdate(
        qr=str(_field(payload, "qr", "") or ""),
        ttl_ms=float(ttl) if isinstance(ttl, (int, float)) else None,
        raw=payload,
    )


@dataclass(frozen=True, slots=True)
class PairingCode:
    """A numeric pairing code for linking without a QR scan.

    Example:
        ```python
        @client.on("pairing_code")
        async def on_pairing(code):
            print(code.code)
        ```
    """

    code: str = ""
    raw: Any = None


def pairing_code_from_payload(payload: Any) -> PairingCode:
    """Map an ``auth_pairing_code`` payload to a :class:`PairingCode`.

    Example:
        ```python
        from zapy import events

        code = events.pairing_code_from_payload({"code": "123-456"})
        ```
    """
    if isinstance(payload, str):
        return PairingCode(code=payload, raw=payload)
    return PairingCode(code=str(_field(payload, "code", "") or ""), raw=payload)


@dataclass(frozen=True, slots=True)
class Paired:
    """Pairing completed; credentials are persisted in the session store.

    Example:
        ```python
        @client.on("paired")
        async def on_paired(event):
            print("paired!")
        ```
    """

    credentials: Any = None
    raw: Any = None


def paired_from_payload(payload: Any) -> Paired:
    """Map an ``auth_paired`` payload to a :class:`Paired`.

    Example:
        ```python
        from zapy import events

        event = events.paired_from_payload({"credentials": {}})
        ```
    """
    if isinstance(payload, Mapping):
        return Paired(credentials=payload.get("credentials"), raw=payload)
    return Paired(credentials=getattr(payload, "credentials", None), raw=payload)


@dataclass(frozen=True, slots=True)
class GroupUpdate:
    """A group lifecycle notification; details live in ``raw``.

    Example:
        ```python
        @client.on("group")
        async def on_group(update):
            print(update.action, update.group_jid)
        ```
    """

    action: str = ""
    group_jid: str | None = None
    author_jid: str | None = None
    timestamp: int | None = None
    raw: Any = None


@dataclass(frozen=True, slots=True)
class PresenceUpdate:
    """A peer presence change (available/unavailable/typing state).

    Example:
        ```python
        @client.on("presence")
        async def on_presence(update):
            print(update.chat, update.state)
        ```
    """

    chat: str | None = None
    state: str = ""
    raw: Any = None


@dataclass(frozen=True, slots=True)
class ChatStateUpdate:
    """A peer chatstate (composing/paused/recording).

    Example:
        ```python
        @client.on("chatstate")
        async def on_chatstate(update):
            print(update.chat, update.state)
        ```
    """

    chat: str | None = None
    state: str = ""
    raw: Any = None


@dataclass(frozen=True, slots=True)
class CallUpdate:
    """An incoming call signal; details live in ``raw``.

    Example:
        ```python
        @client.on("call")
        async def on_call(update):
            print(update.call_id)
        ```
    """

    call_id: str | None = None
    raw: Any = None
