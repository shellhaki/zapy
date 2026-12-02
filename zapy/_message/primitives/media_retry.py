"""Media-reupload request tracking (mirrors ``src/message/primitives/media-retry.ts``).

The seal/open crypto mirrors ``src/media/crypto/media-retry.ts`` (media
layer, ``zapy._media``); the HKDF/AES-GCM construction is pure and uses only
landed ``zapy._crypto`` primitives, so it is mirrored here until the media
layer lands. ``WaAuthCredentials`` comes from ``zapy._auth.types``.

TEMPORARY (sibling layers not yet ported): the timeout/pending constants and
JID helpers below are verbatim ports of ``src/protocol/defaults.ts`` and the
used parts of ``src/protocol/jid.ts``. They move to ``zapy._protocol.*`` once
those land; the call sites already match the canonical shapes.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from zapy._auth.types import WaAuthCredentials
from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import aes_gcm_decrypt, aes_gcm_encrypt
from zapy._crypto.core.random import random_bytes
from zapy._infra.log import Logger
from zapy._message.primitives.ack import build_server_error_receipt_node
from zapy._proto import WAProto_pb2
from zapy._transport.node.helpers import find_node_child, get_node_bytes_content
from zapy._transport.types import BinaryNode
from zapy._util.bytes import assert_byte_length, encode_utf8_text
from zapy._util.collections import set_bounded_map_entry
from zapy._util.primitives import parse_optional_int, to_error

# Verbatim ``src/protocol/defaults.ts`` media rows.
MEDIA_RETRY_TIMEOUT_MS = 60_000
MAX_PENDING_MEDIA_RETRIES = 64

# Verbatim ``src/protocol/defaults.ts`` server names used by the JID helpers.
_HOST_DOMAIN = "s.whatsapp.net"
_GROUP_SERVER = "g.us"
_BROADCAST_SERVER = "broadcast"
_LID_SERVER = "lid"
_HOSTED_SERVER = "hosted"
_HOSTED_LID_SERVER = "hosted.lid"


def _is_group_or_broadcast_jid(jid: str) -> bool:
    return jid.endswith(f"@{_GROUP_SERVER}") or jid.endswith(f"@{_BROADCAST_SERVER}")


def _to_user_jid(jid: str) -> str:
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    colon_index = jid.find(":")
    if colon_index == -1 or colon_index > at_index:
        return jid
    if not jid[colon_index + 1 : at_index].isdigit():
        raise ValueError(f"invalid jid device: {jid}")
    return f"{jid[:colon_index]}@{jid[at_index + 1 :]}"


def _is_own_account_jid(jid: str, me_jid: str | None, me_lid: str | None) -> bool:
    def canonical(value: str) -> str:
        at_index = value.find("@")
        user = value[:at_index].split(":")[0]
        server = value[at_index + 1 :]
        if server == _HOSTED_SERVER:
            server = _HOST_DOMAIN
        elif server == _HOSTED_LID_SERVER:
            server = _LID_SERVER
        return f"{user}@{server}"

    try:
        candidate = canonical(jid)
    except ValueError:
        return False
    for me in (me_jid, me_lid):
        if not me:
            continue
        try:
            if canonical(me) == candidate:
                return True
        except ValueError:
            continue
    return False


WaMediaRetryResultType = str

MEDIA_RETRY_IV_SIZE = 12
_MEDIA_KEY_SIZE = 32
_MEDIA_RETRY_KEY_SIZE = 32
_MEDIA_RETRY_HKDF_INFO = encode_utf8_text("WhatsApp Media Retry Notification")


def _derive_media_retry_key(media_key: bytes | bytearray) -> bytes:
    assert_byte_length(
        media_key,
        _MEDIA_KEY_SIZE,
        f"invalid media key length {len(media_key)}, expected {_MEDIA_KEY_SIZE}",
    )
    return hkdf(bytes(media_key), None, _MEDIA_RETRY_HKDF_INFO, _MEDIA_RETRY_KEY_SIZE)


def _encrypt_server_error_receipt(
    media_key: bytes | bytearray, stanza_id: str, iv: bytes | None = None
) -> tuple[bytes, bytes]:
    key = _derive_media_retry_key(media_key)
    nonce = bytes(iv) if iv is not None else random_bytes(MEDIA_RETRY_IV_SIZE)
    assert_byte_length(
        nonce,
        MEDIA_RETRY_IV_SIZE,
        f"invalid media retry iv length {len(nonce)}, expected {MEDIA_RETRY_IV_SIZE}",
    )
    plaintext = WAProto_pb2.ServerErrorReceipt(stanzaId=stanza_id).SerializeToString()
    return aes_gcm_encrypt(key, nonce, plaintext, encode_utf8_text(stanza_id)), nonce


def _decrypt_media_retry_notification(
    *, media_key: bytes | bytearray, ciphertext: bytes, iv: bytes, stanza_id: str
) -> WAProto_pb2.MediaRetryNotification:
    key = _derive_media_retry_key(media_key)
    assert_byte_length(
        iv,
        MEDIA_RETRY_IV_SIZE,
        f"invalid media retry iv length {len(iv)}, expected {MEDIA_RETRY_IV_SIZE}",
    )
    plaintext = aes_gcm_decrypt(
        key, bytes(iv), bytes(ciphertext), encode_utf8_text(stanza_id)
    )
    notification = WAProto_pb2.MediaRetryNotification()
    notification.ParseFromString(plaintext)
    return notification


def _result_type_name(code: int | None) -> WaMediaRetryResultType:
    values = WAProto_pb2.MediaRetryNotification.ResultType
    if code == values.Value("SUCCESS"):
        return "success"
    if code == values.Value("NOT_FOUND"):
        return "not_found"
    if code == values.Value("DECRYPTION_ERROR"):
        return "decryption_error"
    return "general_error"


@dataclass(frozen=True, slots=True)
class WaMediaRetryResult:
    message_id: str = ""
    result: WaMediaRetryResultType = "general_error"
    result_code: int = 0
    direct_path: str | None = None


@dataclass(frozen=True, slots=True)
class WaMediaRetryRequest:
    message_id: str = ""
    chat_jid: str = ""
    media_key: bytes = b""
    from_me: bool = False
    participant: str | None = None
    timeout_ms: int | None = None


@dataclass(frozen=True, slots=True)
class WaMediaRetryRequesterOptions:
    logger: Logger
    send_node: Callable[[BinaryNode], Awaitable[None]]
    get_current_credentials: Callable[[], WaAuthCredentials | None]
    default_timeout_ms: int | None = None
    max_pending: int | None = None


@dataclass
class _PendingMediaRetry:
    media_key: bytes
    future: asyncio.Future[WaMediaRetryResult]
    timeout_handle: asyncio.TimerHandle


@dataclass(frozen=True, slots=True)
class ParsedMediaRetryNotification:
    message_id: str = ""
    from_: str | None = None
    error_code: int | None = None
    ciphertext: bytes | None = None
    iv: bytes | None = None


def parse_media_retry_notification(
    node: BinaryNode,
) -> ParsedMediaRetryNotification | None:
    """Split a ``mediaretry`` notification into its error or sealed form."""
    message_id = node.attrs.get("id")
    if not message_id:
        return None
    from_jid = node.attrs.get("from")

    error_node = find_node_child(node, "error")
    if error_node is not None:
        error_code = parse_optional_int(error_node.attrs.get("code"))
        if error_code is None:
            return None
        return ParsedMediaRetryNotification(
            message_id=message_id, from_=from_jid, error_code=error_code
        )

    encrypt_node = find_node_child(node, "encrypt")
    if encrypt_node is None:
        return None
    ciphertext = get_node_bytes_content(find_node_child(encrypt_node, "enc_p"))
    iv = get_node_bytes_content(find_node_child(encrypt_node, "enc_iv"))
    if not ciphertext or iv is None or len(iv) != MEDIA_RETRY_IV_SIZE:
        return None
    return ParsedMediaRetryNotification(
        message_id=message_id, from_=from_jid, ciphertext=ciphertext, iv=iv
    )


class MediaRetryRequester:
    """Tracks in-flight media-reupload requests until the sealed answer arrives."""

    def __init__(self, options: WaMediaRetryRequesterOptions) -> None:
        self._logger = options.logger
        self._send_node = options.send_node
        self._get_current_credentials = options.get_current_credentials
        self._default_timeout_ms = (
            options.default_timeout_ms
            if options.default_timeout_ms is not None
            else MEDIA_RETRY_TIMEOUT_MS
        )
        self._max_pending = (
            options.max_pending
            if options.max_pending is not None
            else MAX_PENDING_MEDIA_RETRIES
        )
        self._pending: dict[str, _PendingMediaRetry] = {}

    def request(self, input: WaMediaRetryRequest) -> asyncio.Future[WaMediaRetryResult]:
        """Send the ``server-error`` receipt; resolve when the notification lands.

        Synchronous like the oracle: the in-flight join and the pending entry
        are registered on call, so a second ``request()`` for the same message
        shares the first one's future even before the loop runs. Call from
        async context; validation failures reject the returned future.
        """
        loop = asyncio.get_running_loop()
        in_flight = self._pending.get(input.message_id)
        if in_flight is not None:
            return in_flight.future

        future: asyncio.Future[WaMediaRetryResult] = loop.create_future()
        try:
            self._register(input, future, loop)
        except Exception as error:
            if not future.done():
                future.set_exception(error)
        return future

    def _register(
        self,
        input: WaMediaRetryRequest,
        future: asyncio.Future[WaMediaRetryResult],
        loop: asyncio.AbstractEventLoop,
    ) -> None:
        if not input.message_id:
            raise ValueError("media reupload request requires a message id")
        if not input.chat_jid:
            raise ValueError("media reupload request requires a chat jid")
        timeout_ms = (
            input.timeout_ms
            if input.timeout_ms is not None
            else self._default_timeout_ms
        )

        def on_timeout() -> None:
            self._reject_pending(
                input.message_id,
                ValueError(
                    f"media reupload timeout ({input.message_id}) after {timeout_ms}ms"
                ),
            )

        timeout_handle = loop.call_later(timeout_ms / 1000, on_timeout)
        entry = _PendingMediaRetry(
            media_key=bytes(input.media_key),
            future=future,
            timeout_handle=timeout_handle,
        )
        set_bounded_map_entry(
            self._pending,
            input.message_id,
            entry,
            self._max_pending,
            lambda evicted_key, evicted: self._evict(evicted_key, evicted),
        )

        async def send_request() -> None:
            try:
                await self._send_node(await self._build_request_node(input))
            except Exception as error:
                self._reject_pending(input.message_id, to_error(error))

        loop.create_task(send_request())

    def handle_notification(self, node: BinaryNode) -> None:
        """Settle the pending request a ``mediaretry`` notification answers."""
        notification_logger = self._logger.child({"id": node.attrs.get("id")})
        parsed = parse_media_retry_notification(node)
        if parsed is None:
            notification_logger.warn(
                "failed to parse mediaretry notification",
                {"from": node.attrs.get("from")},
            )
            return
        entry = self._pending.get(parsed.message_id)
        if entry is None:
            notification_logger.debug(
                "mediaretry notification without a pending request"
            )
            return
        credentials = self._get_current_credentials()
        if parsed.from_ and not _is_own_account_jid(
            parsed.from_,
            credentials.me_jid if credentials is not None else None,
            credentials.me_lid if credentials is not None else None,
        ):
            notification_logger.warn(
                "mediaretry notification did not come from this account",
                {"from": parsed.from_},
            )
        if parsed.ciphertext is None:
            assert parsed.error_code is not None
            self._settle(
                WaMediaRetryResult(
                    message_id=parsed.message_id,
                    result=_result_type_name(parsed.error_code),
                    result_code=parsed.error_code,
                )
            )
            return
        try:
            decoded = _decrypt_media_retry_notification(
                media_key=entry.media_key,
                ciphertext=parsed.ciphertext,
                iv=parsed.iv if parsed.iv is not None else b"",
                stanza_id=parsed.message_id,
            )
            if decoded.stanzaId != parsed.message_id:
                raise ValueError(
                    f"mediaretry stanza id mismatch: sealed {decoded.stanzaId}"
                )
            result_code = (
                decoded.result
                if decoded.HasField("result")
                else WAProto_pb2.MediaRetryNotification.ResultType.Value(
                    "GENERAL_ERROR"
                )
            )
            result = WaMediaRetryResult(
                message_id=parsed.message_id,
                result=_result_type_name(result_code),
                result_code=result_code,
                direct_path=decoded.directPath
                if decoded.HasField("directPath")
                else None,
            )
        except Exception as error:
            normalized = to_error(error)
            notification_logger.warn(
                "failed to open mediaretry notification", {"message": str(normalized)}
            )
            self._reject_pending(parsed.message_id, normalized)
            return
        self._settle(result)

    async def _build_request_node(self, input: WaMediaRetryRequest) -> BinaryNode:
        credentials = self._get_current_credentials()
        own_jid: str | None = None
        if credentials is not None:
            own_jid = (
                credentials.me_lid
                if credentials.me_lid is not None
                else credentials.me_jid
            )
        if not own_jid:
            raise ValueError("media reupload request requires a paired session")
        ciphertext, iv = _encrypt_server_error_receipt(
            input.media_key, input.message_id
        )
        return build_server_error_receipt_node(
            id=input.message_id,
            to=_to_user_jid(own_jid),
            encrypt_ciphertext=ciphertext,
            encrypt_iv=iv,
            rmr_jid=input.chat_jid,
            rmr_from_me=input.from_me,
            rmr_participant=(
                _to_user_jid(input.participant)
                if input.participant and _is_group_or_broadcast_jid(input.chat_jid)
                else None
            ),
        )

    def _take_pending(self, message_id: str) -> _PendingMediaRetry | None:
        entry = self._pending.get(message_id)
        if entry is None:
            return None
        entry.timeout_handle.cancel()
        del self._pending[message_id]
        return entry

    def _reject_pending(self, message_id: str, error: Exception) -> None:
        entry = self._take_pending(message_id)
        if entry is not None and not entry.future.done():
            entry.future.set_exception(error)

    def _settle(self, result: WaMediaRetryResult) -> None:
        entry = self._take_pending(result.message_id)
        if entry is None:
            return
        self._logger.debug(
            "media reupload resolved",
            {
                "id": result.message_id,
                "result": result.result,
                "hasDirectPath": result.direct_path is not None,
            },
        )
        if not entry.future.done():
            entry.future.set_result(result)

    def _evict(self, evicted_key: str, evicted: _PendingMediaRetry) -> None:
        evicted.timeout_handle.cancel()
        self._logger.warn(
            "media reupload pending entry evicted: capacity reached",
            {"evictedId": evicted_key, "maxPending": self._max_pending},
        )
        if not evicted.future.done():
            evicted.future.set_exception(
                ValueError(
                    f"media reupload evicted from pending map (id={evicted_key})"
                )
            )


def create_media_retry_requester(
    options: WaMediaRetryRequesterOptions,
) -> MediaRetryRequester:
    """Create a media-reupload requester (mirrors ``createMediaRetryRequester``)."""
    return MediaRetryRequester(options)
