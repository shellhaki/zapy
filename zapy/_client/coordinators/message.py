"""Outbound message coordinator (mirrors ``WaMessageCoordinator``).

Coordinates outbound message sending, receipts, addon decryption, media
upload/download, and the related MEX account queries.
"""

from __future__ import annotations

import asyncio
import base64
import json
import math
import os
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import Any, BinaryIO, Protocol, cast

# NOTE: ``zapy._client.types`` stays the first ``zapy`` import: importing it
# completes the ``zapy._auth.types`` import cycle before the stanza-event
# modules below execute (mirrors the import order in ``zapy._client.types``).
from zapy._client import types as _client_types
from zapy._client.coordinators.message_dispatch import WaGroupHistoryAudience
from zapy._client.media import (
    WaDownloadMediaOptions as _MediaDownloadOptions,
    download_media_message as _download_media_message,
)
from zapy._media.transfer.client import WaMediaTransferClient
from zapy._client.events.receipt import ReceiptTarget, aggregate_receipt_targets
from zapy._infra.log import Logger
from zapy._message.crypto.addon_crypto import (
    build_addon_sender_pairs,
    collect_unique_user_jids,
    decode_addon_plaintext,
    decrypt_addon_payload_with_sender_fallback,
    identify_encrypted_addon,
    resolve_addon_parent_sender_from_key,
    resolve_parent_message_secret,
    resolve_poll_option_names,
)
from zapy._message.context_info import proto_message_to_dict
from zapy._message.encode.content import MessageDict, unwrap_message
from zapy._message.encode.media_payload import resolve_media_payload
from zapy._message.kinds.group_history import encode_group_history_bundle
from zapy._message.messaging import is_group_jid
from zapy._message.messaging.messages import WaMediaMessageOptions, upload_media
from zapy._message.primitives.media_retry import WaMediaRetryRequest, WaMediaRetryResult
from zapy._message.primitives.peer_data_operation import PeerDataOperationSendResult
from zapy._message.types import (
    WaMessagePublishResult,
    WaSendMessageContent,
    WaSendReceiptEventOptions,
    WaSendReceiptInput,
    WaSendReceiptOptions,
)
from zapy._proto import WAProto_pb2
from zapy._protocol import defaults as _defaults
from zapy._store.contracts.message import WaMessageStore
from zapy._store.contracts.message_secret import WaMessageSecretStore
from zapy._transport.types import BinaryNode
from zapy._util.coercion import resolve_optional_positive, resolve_positive
from zapy._util.primitives import to_error

# TEMPORARY (sibling protocol layer not yet ported): verbatim ports of the
# used parts of ``src/protocol/jid.ts``. They move to ``zapy._protocol.jid``
# once that lands; the call sites already match the canonical shapes.
_MAX_SAFE_INTEGER = 2**53 - 1


def _normalize_recipient_jid(to: str) -> str:
    """Normalize a user-supplied recipient into a canonical JID."""
    text = to.strip()
    if len(text) == 0:
        raise ValueError("recipient cannot be empty")
    has_dash = False
    for char in text:
        if char == "@":
            return text
        if char == "-":
            has_dash = True
    digits = "".join(char for char in text if "0" <= char <= "9")
    if has_dash:
        return f"{text}@{_defaults.GROUP_SERVER}"
    if len(digits) == 0:
        raise ValueError(f"invalid recipient: {to}")
    return f"{digits}@{_defaults.HOST_DOMAIN}"


def _parse_signal_address_parts(jid: str) -> tuple[str, str, int]:
    """Split a JID into ``(user, server, device)``."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    server = jid[at_index + 1 :]
    colon_index = jid.find(":")
    if colon_index == -1 or colon_index > at_index:
        return jid[:at_index], server, 0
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
    return jid[:colon_index], server, device


def _apply_device_to_jid(user_jid: str, device: int | None) -> str:
    """Append ``:device`` to a bare user JID; falsy devices are a no-op."""
    if not device:
        return user_jid
    user, server, _ = _parse_signal_address_parts(user_jid)
    return f"{user}:{device}@{server or _defaults.HOST_DOMAIN}"


# TEMPORARY (sibling media layer not yet ported): verbatim copy of the
# ``MEDIA_UPLOAD_PATHS`` rows this coordinator addresses. The canonical table
# lives in the media layer once it lands.
MEDIA_UPLOAD_PATHS: dict[str, str] = {
    "image": "/mms/image",
    "video": "/mms/video",
    "audio": "/mms/audio",
    "document": "/mms/document",
    "sticker": "/mms/sticker",
    "gif": "/mms/gif",
    "ptt": "/mms/ptt",
    "ptv": "/mms/video",
    "ads-image": "/mms/ads-image",
    "ads-video": "/mms/ads-video",
    "group-history": "/mms/group-history",
    "md-app-state": "/mms/md-app-state",
    "md-msg-hist": "/mms/md-msg-hist",
    "music-artwork": "/mms/music-artwork",
    "newsletter-music-artwork": "/mms/newsletter-music-artwork",
    "sticker-pack": "/mms/sticker-pack",
    "thumbnail-document": "/mms/thumbnail-document",
    "thumbnail-image": "/mms/thumbnail-image",
    "thumbnail-link": "/mms/thumbnail-link",
    "thumbnail-sticker-pack": "/mms/thumbnail-sticker-pack",
    "thumbnail-video": "/mms/thumbnail-video",
    "waffle-image": "/mms/waffle-image",
    "waffle-video": "/mms/waffle-video",
}

# TEMPORARY (sibling transport layer not yet ported): minimal verbatim port
# of ``dispatchMexQuery``/``runMexQuery`` from
# ``src/transport/node/mex/client.ts`` covering the JSON response path every
# message operation uses. The argo binary path belongs to the mex worker.
_MEX_DEFAULT_TIMEOUT_MS = 32_000


class WaMexQuerySocket(Protocol):
    """Structural mex socket (mirrors ``WaMexQuerySocket``)."""

    async def query(self, node: BinaryNode, timeout_ms: int) -> BinaryNode: ...


async def _run_mex_query(
    socket: WaMexQuerySocket,
    op_name: str,
    doc_id: str,
    variables: dict[str, Any],
) -> Any | None:
    """Run one mex operation and return its ``data`` payload (or ``None``)."""
    from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
    from zapy._transport.node.helpers import find_node_child
    from zapy._transport.node.query import assert_iq_result

    body = json.dumps(
        {"queryId": doc_id, "variables": variables}, separators=(",", ":")
    )
    node = BinaryNode(
        tag=WA_NODE_TAGS["IQ"],
        attrs={
            "to": _defaults.HOST_DOMAIN,
            "type": WA_IQ_TYPES["GET"],
            "xmlns": WA_XMLNS["MEX"],
        },
        content=[BinaryNode(tag="query", attrs={"query_id": doc_id}, content=body)],
    )
    response = await socket.query(node, _MEX_DEFAULT_TIMEOUT_MS)
    assert_iq_result(response, f"mex/{op_name}")
    result = find_node_child(response, "result")
    if result is None:
        raise ValueError(f"mex/{op_name} response missing <result>")
    if result.attrs.get("format", "json") != "json":
        raise NotImplementedError(
            "zapy._client.coordinators.message: mex argo payloads are not "
            "ported yet, see PORTING_STATUS.md"
        )
    raw = result.content
    if isinstance(raw, list) or raw is None:
        raise ValueError(f"mex/{op_name} response missing <result>")
    payload: Any = json.loads(
        raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    )
    if not isinstance(payload, dict):
        return None
    errors = payload.get("errors")
    if isinstance(errors, list) and len(errors) > 0:
        parts: list[str] = []
        for entry in errors:
            if not isinstance(entry, dict):
                parts.append("?: ? @")
                continue
            extensions = entry.get("extensions")
            code = (
                extensions.get("error_code") if isinstance(extensions, dict) else None
            )
            path = entry.get("path")
            path_text = (
                ".".join(str(part) for part in path) if isinstance(path, list) else ""
            )
            parts.append(
                f"{code if code is not None else '?'}: "
                f"{entry.get('message') or '?'} @{path_text}"
            )
        raise ValueError(f"mex/{op_name} errors: {'; '.join(parts)}")
    return payload.get("data")


def _try_as_string(value: Any) -> str | None:
    """Lenient string coercion for external JSON payloads; else ``None``."""
    return value if isinstance(value, str) and len(value) > 0 else None


def _try_as_number(value: Any) -> float | None:
    """Lenient number coercion for external JSON payloads; else ``None``."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        normalized = value.strip()
        if not normalized:
            return None
        try:
            return int(normalized)
        except ValueError:
            pass
        try:
            parsed = float(normalized)
        except ValueError:
            return None
        return parsed if math.isfinite(parsed) else None
    return None


def _error_message(error: object) -> str:
    """Readable message for a caught error (mirrors ``toError().message``)."""
    return str(to_error(error))


def _long_to_number(value: Any) -> int:
    """Coerce a protobuf timestamp to int; missing/non-numeric is ``0``."""
    if value is None:
        return 0
    if isinstance(value, bool):
        return 0
    if isinstance(value, (int, float)):
        if not math.isfinite(value) or abs(value) > _MAX_SAFE_INTEGER:
            return 0
        return int(value)
    to_number = getattr(value, "toNumber", None)
    if callable(to_number):
        try:
            return _long_to_number(to_number())
        except Exception:
            return 0
    return 0


def _json_safe(value: Any) -> Any:
    """Convert bytes to base64 strings so a message dict survives ``ParseDict``."""
    if isinstance(value, dict):
        return {key: _json_safe(item) for key, item in value.items()}
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode("ascii")
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    return value


def _message_to_proto(data: MessageDict) -> WAProto_pb2.Message:
    """Rebuild a protobuf message from a message dict (inverse of decode)."""
    from google.protobuf import json_format

    return json_format.ParseDict(_json_safe(data), WAProto_pb2.Message())


# Persist IDs vendored from ``spec/mex`` (``WA_MEX_PERSIST_IDS``).
_MEX_PERSIST_IDS: dict[str, str] = {
    "FetchReachoutTimelock": "2398367752030964",
    "FetchNewChatMessageCappingInfo": "27910975521856601",
}

# Request type vendored from ``WAProto`` (``PeerDataOperationRequestType``).
_HISTORY_SYNC_ON_DEMAND = int(
    WAProto_pb2.Message.PeerDataOperationRequestType.Value("HISTORY_SYNC_ON_DEMAND")
)

# MIME type the group-history bundle is uploaded and advertised under.
_GROUP_HISTORY_BUNDLE_MIMETYPE = "application/protobuf"

_SIDECAR_UPLOAD_TYPES = frozenset({"video", "ptv", "audio", "gif", "ptt"})

WaUploadMediaSource = bytes | bytearray | str | BinaryIO

WaUploadMediaType = str


@dataclass(frozen=True, slots=True)
class WaUploadMediaOptions:
    """Media upload options (mirrors ``WaUploadMediaOptions``)."""

    type: str = "image"
    mimetype: str | None = None
    media_key: bytes | None = None
    sidecar: bool | None = None
    first_frame_length: int | None = None
    timeout_ms: float | None = None
    signal: Any | None = None


@dataclass(frozen=True, slots=True)
class WaMediaUploadResult:
    """Reusable upload descriptor plus the media-key timestamp and mimetype."""

    url: str = ""
    direct_path: str = ""
    media_key: bytes = b""
    file_sha256: bytes = b""
    file_enc_sha256: bytes = b""
    file_length: int = 0
    media_key_timestamp: int = 0
    mimetype: str | None = None
    streaming_sidecar: bytes | None = None
    first_frame_sidecar: bytes | None = None
    first_frame_length: int | None = None
    metadata_url: str | None = None


@dataclass(frozen=True, slots=True)
class WaMediaUploadInput:
    """Input for the media ``upload_media`` seam (mirrors ``WaMediaUploadInput``)."""

    source: Any = None
    crypto_type: str = ""
    upload_path: str = ""
    content_type: str | None = None
    media_key: bytes | None = None
    sidecar: bool = False
    first_frame_length: int | None = None
    timeout_ms: float | None = None
    signal: Any | None = None
    log_label: str | None = None


@dataclass(frozen=True, slots=True)
class WaRequestHistorySyncInput:
    """Backfill request for older messages of one chat."""

    chat_jid: str = ""
    oldest_msg_id: str | None = None
    oldest_msg_from_me: bool | None = None
    oldest_msg_timestamp_ms: int | None = None
    count: int | None = None


@dataclass(frozen=True, slots=True)
class WaRequestHistorySyncResult:
    """Protocol message id of a dispatched history-sync request."""

    message_id: str = ""


@dataclass(frozen=True, slots=True)
class WaShareGroupHistoryInput:
    """Members, windowing, or explicit messages for a group-history share."""

    to_jids: tuple[str, ...] = ()
    count: int | None = None
    since_ms: int | None = None
    messages: tuple[MessageDict, ...] | None = None
    out_of_window_pinned_messages: tuple[MessageDict, ...] | None = None


@dataclass(frozen=True, slots=True)
class WaShareGroupHistoryResult:
    """Bundle/notice stanza ids plus the audience split of a history share."""

    bundle_message_id: str = ""
    notice_message_id: str | None = None
    messages_count: int = 0
    history_receivers: tuple[str, ...] = ()
    non_history_receivers: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class WaSyncSignalSessionOptions:
    """Session resync mode: ensure-only, force rebuild, or identity change."""

    force: bool = False
    reason_identity: bool = False


@dataclass(frozen=True, slots=True)
class WaRequestMediaReuploadOptions:
    """Timeout override for an explicit media-reupload request."""

    timeout_ms: int | None = None


@dataclass(frozen=True, slots=True)
class WaReachoutTimelock:
    """Server-side reachout throttle for cold outreach to non-contacts."""

    is_active: bool = False
    enforcement_type: str | None = None
    enforcement_ends_at: float | None = None


WaMessageCappingType = str


@dataclass(frozen=True, slots=True)
class WaMessageCappingInfo:
    """Per-cycle new-chat message-capping quota, usage, and status flags."""

    total_quota: float | None = None
    used_quota: float | None = None
    cycle_start_at: float | None = None
    cycle_end_at: float | None = None
    server_sent_at: float | None = None
    ote_status: str | None = None
    mv_status: str | None = None
    capping_status: str | None = None


class WaMessageDispatchProtocol(Protocol):
    """Structural message-dispatch surface (mirrors the dispatch coordinator)."""

    async def send_message(
        self,
        to: str,
        content: WaSendMessageContent,
        options: _client_types.WaSendMessageOptions | None = None,
    ) -> WaMessagePublishResult: ...
    async def send_receipt(self, input: WaSendReceiptInput) -> None: ...
    async def sync_signal_session(
        self, jid: str, options: WaSyncSignalSessionOptions
    ) -> None: ...
    async def resolve_group_history_audience(
        self, group_jid: str, to_jids: Sequence[str]
    ) -> WaGroupHistoryAudience: ...


class WaMediaRetryProtocol(Protocol):
    """Structural media-retry surface (mirrors ``MediaRetryRequester``)."""

    def request(
        self, input: WaMediaRetryRequest
    ) -> asyncio.Future[WaMediaRetryResult]: ...


class WaPeerDataOperationProtocol(Protocol):
    """Structural PDO surface (mirrors ``PeerDataOperationRequester``)."""

    async def send(
        self, request_type: int, body: dict[str, Any]
    ) -> PeerDataOperationSendResult: ...


class WaTrustedContactTokenProtocol(Protocol):
    """Structural trusted-contact-token surface used on identity change."""

    async def reissue_on_identity_change(self, jid: str) -> None: ...


@dataclass(frozen=True, slots=True)
class WaMessageCoordinatorDeps:
    """Dependencies for :class:`WaMessageCoordinator`."""

    message_dispatch: WaMessageDispatchProtocol
    media_transfer: Any
    media_retry: WaMediaRetryProtocol
    media_upload_options: WaMediaMessageOptions
    logger: Logger
    message_store: WaMessageStore
    message_secret_store: WaMessageSecretStore
    trusted_contact_token: WaTrustedContactTokenProtocol
    emit_addon: Callable[[_client_types.WaIncomingAddonEvent], None]
    mex_socket: WaMexQuerySocket
    peer_data_operation: WaPeerDataOperationProtocol
    is_group_history_send_enabled: Callable[[], bool]
    get_ab_prop_number: Callable[[str], int]


def _oldest_timestamp_seconds(messages: Sequence[MessageDict]) -> int | None:
    """Oldest ``messageTimestamp`` across ``messages`` (seconds)."""
    oldest: int | None = None
    for item in messages:
        timestamp = _long_to_number(item.get("messageTimestamp"))
        if timestamp > 0 and (oldest is None or timestamp < oldest):
            oldest = timestamp
    return oldest


def _parse_reachout_timelock_mex_response(data: Any) -> WaReachoutTimelock:
    record = data if isinstance(data, dict) else {}
    root = record.get("xwa2_fetch_account_reachout_timelock")
    root_record = root if isinstance(root, dict) else {}
    return WaReachoutTimelock(
        is_active=root_record.get("is_active") is True,
        enforcement_type=_try_as_string(root_record.get("enforcement_type")),
        enforcement_ends_at=_try_as_number(root_record.get("time_enforcement_ends")),
    )


def _parse_message_capping_mex_response(data: Any) -> WaMessageCappingInfo:
    record = data if isinstance(data, dict) else {}
    root = record.get("xwa2_message_capping_info")
    root_record = root if isinstance(root, dict) else {}
    return WaMessageCappingInfo(
        total_quota=_try_as_number(root_record.get("total_quota")),
        used_quota=_try_as_number(root_record.get("used_quota")),
        cycle_start_at=_try_as_number(root_record.get("cycle_start_timestamp")),
        cycle_end_at=_try_as_number(root_record.get("cycle_end_timestamp")),
        server_sent_at=_try_as_number(root_record.get("server_sent_timestamp")),
        ote_status=_try_as_string(root_record.get("ote_status")),
        mv_status=_try_as_string(root_record.get("mv_status")),
        capping_status=_try_as_string(root_record.get("capping_status")),
    )


async def _normalize_upload_source(source: WaUploadMediaSource) -> bytes | BinaryIO:
    """Normalize an upload source to bytes or a binary stream."""
    if isinstance(source, (bytes, bytearray)):
        return bytes(source)
    if isinstance(source, str):
        if not os.path.isfile(source):
            raise ValueError(f"media upload received unreadable file: {source}")
        return open(source, "rb")
    if hasattr(source, "read"):
        return source
    raise ValueError("media upload received unsupported source type")


class WaMessageCoordinator:
    """Outbound messaging: sends, receipts, addons, media, MEX queries."""

    def __init__(self, deps: WaMessageCoordinatorDeps) -> None:
        self._message_dispatch = deps.message_dispatch
        self._media_transfer = deps.media_transfer
        self._media_retry = deps.media_retry
        self._media_upload_options = deps.media_upload_options
        self._logger = deps.logger
        self._message_store = deps.message_store
        self._message_secret_store = deps.message_secret_store
        self._trusted_contact_token = deps.trusted_contact_token
        self._emit_addon = deps.emit_addon
        self._mex_socket = deps.mex_socket
        self._peer_data_operation = deps.peer_data_operation
        self._is_group_history_send_enabled = deps.is_group_history_send_enabled
        self._get_ab_prop_number = deps.get_ab_prop_number

    async def request_history_sync(
        self, input: WaRequestHistorySyncInput
    ) -> WaRequestHistorySyncResult:
        """Ask the server to backfill older messages; resolves on dispatch."""
        chat_jid = _normalize_recipient_jid(input.chat_jid)
        on_demand_count = resolve_optional_positive(input.count, "count")
        timestamp_ms = input.oldest_msg_timestamp_ms
        if timestamp_ms is not None:
            if (
                isinstance(timestamp_ms, bool)
                or not isinstance(timestamp_ms, (int, float))
                or not math.isfinite(timestamp_ms)
                or int(timestamp_ms) != timestamp_ms
                or abs(timestamp_ms) > _MAX_SAFE_INTEGER
                or timestamp_ms < 0
            ):
                raise ValueError(
                    f"invalid oldestMsgTimestampMs: {input.oldest_msg_timestamp_ms}"
                )
        request: dict[str, Any] = {
            "chatJid": chat_jid,
            "supportInlineResponse": True,
        }
        if input.oldest_msg_id is not None:
            request["oldestMsgId"] = input.oldest_msg_id
        if input.oldest_msg_from_me is not None:
            request["oldestMsgFromMe"] = input.oldest_msg_from_me
        if timestamp_ms is not None:
            request["oldestMsgTimestampMs"] = timestamp_ms
        if on_demand_count is not None:
            request["onDemandMsgCount"] = on_demand_count
        result = await self._peer_data_operation.send(
            _HISTORY_SYNC_ON_DEMAND, {"historySyncOnDemandRequest": request}
        )
        return WaRequestHistorySyncResult(message_id=result.message_id)

    async def share_group_history(
        self, group_jid: str, input: WaShareGroupHistoryInput
    ) -> WaShareGroupHistoryResult:
        """Share recent group history with newly joined members."""
        normalized_group_jid = _normalize_recipient_jid(group_jid)
        if not is_group_jid(normalized_group_jid):
            raise ValueError(
                f"shareGroupHistory requires a group jid: {normalized_group_jid}"
            )
        if len(input.to_jids) == 0:
            raise ValueError("shareGroupHistory requires at least one recipient")
        message_limit = resolve_positive(
            input.count,
            self._get_ab_prop_number("group_history_message_count_limit"),
            "count",
        )
        if not self._is_group_history_send_enabled():
            raise ValueError(
                "shareGroupHistory is disabled for this account "
                "(group_history_send is off)"
            )
        audience = await self._message_dispatch.resolve_group_history_audience(
            normalized_group_jid, input.to_jids
        )
        if audience.requested_self:
            raise ValueError(
                "shareGroupHistory cannot share history with this account itself"
            )
        if len(audience.unknown_jids) > 0:
            raise ValueError(
                "shareGroupHistory recipients are not members of the group "
                f"(addressing mode: {audience.addressing_mode}): "
                f"{', '.join(audience.unknown_jids)}"
            )
        if len(audience.history_receivers) == 0:
            raise ValueError("shareGroupHistory resolved no recipients")
        messages: Sequence[MessageDict]
        if input.messages is not None:
            messages = input.messages
        else:
            messages = await self._load_group_history_messages(
                normalized_group_jid, message_limit, input.since_ms
            )
        if len(messages) == 0:
            raise ValueError("shareGroupHistory found no messages to share")
        bundle = encode_group_history_bundle(
            messages, input.out_of_window_pinned_messages
        )
        upload = await upload_media(
            self._media_upload_options,
            WaMediaUploadInput(
                source=bundle.compressed,
                crypto_type="group-history",
                upload_path=MEDIA_UPLOAD_PATHS["group-history"],
                content_type=_GROUP_HISTORY_BUNDLE_MIMETYPE,
                sidecar=False,
                log_label="group history bundle upload",
            ),
        )
        oldest_in_window = _oldest_timestamp_seconds(messages)
        out_of_window = list(input.out_of_window_pinned_messages or [])
        oldest_pin = _oldest_timestamp_seconds(out_of_window)
        if oldest_pin is None:
            oldest_in_bundle = oldest_in_window
        elif oldest_in_window is None:
            oldest_in_bundle = oldest_pin
        else:
            oldest_in_bundle = min(oldest_in_window, oldest_pin)
        metadata: dict[str, Any] = {
            "historyReceivers": list(audience.history_receivers),
            "nonHistoryReceivers": list(audience.non_history_receivers),
            "messageCount": len(messages),
            "oldestMessageTimestampInWindow": oldest_in_window,
            "oldestMessageTimestampInBundle": oldest_in_bundle,
        }
        clock = self._media_upload_options.server_clock
        media_key_timestamp = (
            clock.now_seconds() if clock is not None else int(time.time())
        )
        bundle_result = await self.send(
            normalized_group_jid,
            {
                "messageHistoryBundle": {
                    "mimetype": _GROUP_HISTORY_BUNDLE_MIMETYPE,
                    "fileSha256": upload.file_sha256,
                    "fileEncSha256": upload.file_enc_sha256,
                    "mediaKey": upload.media_key,
                    "directPath": upload.direct_path,
                    "mediaKeyTimestamp": media_key_timestamp,
                    "messageHistoryMetadata": metadata,
                }
            },
        )
        notice_message_id: str | None = None
        try:
            notice_message_id = (
                await self.send(
                    normalized_group_jid,
                    {"messageHistoryNotice": {"messageHistoryMetadata": metadata}},
                )
            ).id
        except Exception as error:
            self._logger.warn(
                "group history notice failed after the bundle was delivered",
                {
                    "groupJid": normalized_group_jid,
                    "id": bundle_result.id,
                    "receiverCount": len(audience.history_receivers),
                    "message": _error_message(error),
                },
            )
        self._logger.debug(
            "shared group history",
            {
                "groupJid": normalized_group_jid,
                "id": bundle_result.id,
                "messagesCount": len(messages),
                "receiverCount": len(audience.history_receivers),
            },
        )
        return WaShareGroupHistoryResult(
            bundle_message_id=bundle_result.id,
            notice_message_id=notice_message_id,
            messages_count=len(messages),
            history_receivers=tuple(audience.history_receivers),
            non_history_receivers=tuple(audience.non_history_receivers),
        )

    async def _load_group_history_messages(
        self, group_jid: str, limit: int, since_ms: int | None
    ) -> list[MessageDict]:
        """Read the most recent group messages back out of the mailbox store."""
        records = await self._message_store.list_by_thread(group_jid, limit)
        messages: list[MessageDict] = []
        for record in records:
            if not record.message_bytes:
                continue
            if since_ms is not None and (record.timestamp_ms or 0) < since_ms:
                continue
            decoded = WAProto_pb2.Message()
            decoded.ParseFromString(bytes(record.message_bytes))
            key: dict[str, Any] = {
                "id": record.id,
                "remoteJid": group_jid,
                "fromMe": record.from_me,
                "participant": record.participant_jid or record.sender_jid,
            }
            messages.append(
                {
                    "key": key,
                    "message": proto_message_to_dict(decoded),
                    "messageTimestamp": int((record.timestamp_ms or 0) // 1_000),
                }
            )
        return messages

    async def get_reachout_timelock(self) -> WaReachoutTimelock:
        """Fetch the server-side reachout timelock for cold outreach."""
        data = await _run_mex_query(
            self._mex_socket,
            "FetchReachoutTimelock",
            _MEX_PERSIST_IDS["FetchReachoutTimelock"],
            {},
        )
        return _parse_reachout_timelock_mex_response(data)

    async def get_new_chat_message_capping(
        self, type: WaMessageCappingType = "INDIVIDUAL_NEW_CHAT_THREAD"
    ) -> WaMessageCappingInfo:
        """Fetch the per-cycle new-chat message-capping info."""
        data = await _run_mex_query(
            self._mex_socket,
            "FetchNewChatMessageCappingInfo",
            _MEX_PERSIST_IDS["FetchNewChatMessageCappingInfo"],
            {"input": {"type": type}},
        )
        return _parse_message_capping_mex_response(data)

    async def sync_signal_session(
        self,
        jid: str,
        options: bool | WaSyncSignalSessionOptions | None = None,
    ) -> None:
        """Ensure, rebuild, or identity-reset the Signal session for ``jid``."""
        if isinstance(options, bool):
            normalized = WaSyncSignalSessionOptions(reason_identity=options)
        elif options is None:
            normalized = WaSyncSignalSessionOptions()
        else:
            normalized = options
        await self._message_dispatch.sync_signal_session(jid, normalized)
        if normalized.reason_identity:
            task = asyncio.ensure_future(
                self._trusted_contact_token.reissue_on_identity_change(jid)
            )

            def _done(finished: asyncio.Task[None]) -> None:
                try:
                    finished.result()
                except Exception as error:
                    self._logger.warn(
                        "tc token reissue on identity change failed",
                        {"jid": jid, "message": _error_message(error)},
                    )

            task.add_done_callback(_done)

    async def send(
        self,
        to: str,
        content: WaSendMessageContent,
        options: _client_types.WaSendMessageOptions | None = None,
    ) -> WaMessagePublishResult:
        """Send a message of any kind to ``to``; resolves with the publish result."""
        return await self._message_dispatch.send_message(
            to,
            content,
            options if options is not None else _client_types.WaSendMessageOptions(),
        )

    async def send_receipt(
        self,
        first: str
        | _client_types.WaIncomingMessageEvent
        | Sequence[_client_types.WaIncomingMessageEvent],
        second: str | Sequence[str] | WaSendReceiptEventOptions | None = None,
        third: WaSendReceiptOptions | None = None,
    ) -> None:
        """Send delivery/read/played/inactive receipts for message ids."""
        if isinstance(first, str):
            ids = cast(str | Sequence[str], second)
            await self._dispatch_receipt(
                first, ids, third if third is not None else WaSendReceiptOptions()
            )
            return
        events = (
            [first]
            if isinstance(first, _client_types.WaIncomingMessageEvent)
            else list(first)
        )
        options = (
            second
            if isinstance(second, WaSendReceiptEventOptions)
            else WaSendReceiptEventOptions()
        )
        targets: list[ReceiptTarget] = []
        for event in events:
            key = event.key
            if key is None or not key.remote_jid or not key.id:
                raise ValueError("sendReceipt event is missing key.remoteJid or key.id")
            sender_jid = key.participant or key.remote_jid
            targets.append(
                ReceiptTarget(
                    chat_jid=key.remote_jid,
                    id=key.id,
                    sender_jid=_apply_device_to_jid(sender_jid, key.sender_device)
                    if sender_jid
                    else None,
                    is_group_chat=key.is_group,
                    is_broadcast_chat=key.is_broadcast,
                )
            )
        for group in aggregate_receipt_targets(targets):
            await self._dispatch_receipt(
                group.jid,
                group.ids,
                WaSendReceiptOptions(
                    type=options.type,
                    recipient=options.recipient,
                    category=options.category,
                    from_=options.from_,
                    t=options.t,
                    peer_participant_pn=options.peer_participant_pn,
                    content=options.content,
                    participant=group.participant,
                ),
            )

    async def upload(
        self, source: WaUploadMediaSource, options: WaUploadMediaOptions
    ) -> WaMediaUploadResult:
        """Encrypt and upload standalone media; returns the reusable descriptor."""
        upload_path = MEDIA_UPLOAD_PATHS.get(options.type)
        if upload_path is None:
            raise ValueError(f"unknown media upload type: {options.type}")
        result = await upload_media(
            self._media_upload_options,
            WaMediaUploadInput(
                source=await _normalize_upload_source(source),
                crypto_type=options.type,
                upload_path=upload_path,
                content_type=options.mimetype,
                media_key=options.media_key,
                sidecar=options.sidecar
                if options.sidecar is not None
                else options.type in _SIDECAR_UPLOAD_TYPES,
                first_frame_length=options.first_frame_length,
                timeout_ms=options.timeout_ms,
                signal=options.signal,
                log_label="user media upload",
            ),
        )
        clock = self._media_upload_options.server_clock
        return WaMediaUploadResult(
            url=result.url,
            direct_path=result.direct_path,
            media_key=result.media_key,
            file_sha256=result.file_sha256,
            file_enc_sha256=result.file_enc_sha256,
            file_length=result.file_length,
            media_key_timestamp=clock.now_seconds()
            if clock is not None
            else int(time.time()),
            mimetype=options.mimetype,
            streaming_sidecar=getattr(result, "streaming_sidecar", None),
            first_frame_sidecar=getattr(result, "first_frame_sidecar", None),
            first_frame_length=getattr(result, "first_frame_length", None),
            metadata_url=getattr(result, "metadata_url", None),
        )

    async def download(
        self,
        source: _client_types.WaIncomingMessageEvent | MessageDict,
        options: _client_types.WaDownloadMediaOptions | None = None,
    ) -> Any:
        """Download and decrypt media (bytes; the oracle returns a stream).

        The port buffers through :func:`download_media_message`, so the
        stream-vs-bytes gap documented there applies here too.
        """
        opts = options or _client_types.WaDownloadMediaOptions()
        transfer = self._media_transfer or WaMediaTransferClient()
        message = (
            source.message
            if isinstance(source, _client_types.WaIncomingMessageEvent)
            else source
        )
        if not isinstance(message, dict):
            raise ValueError("message has no downloadable media")
        return await _download_media_message(
            message,
            _MediaDownloadOptions(
                max_bytes=opts.max_bytes,
                timeout_ms=None if opts.timeout_ms is None else int(opts.timeout_ms),
            ),
            transfer,
        )

    async def download_to_file(
        self,
        source: _client_types.WaIncomingMessageEvent | MessageDict,
        file_path: str,
        options: _client_types.WaDownloadMediaOptions | None = None,
    ) -> None:
        """Write decrypted media to ``file_path`` (no partial file is left).

        The oracle pipes the live stream, so a failure there can leave a
        partial file; the port downloads first and writes once, so a
        failure leaves nothing behind.
        """
        data = await self.download(source, options)
        with open(file_path, "wb") as handle:
            handle.write(bytes(data))

    async def download_bytes(
        self,
        source: _client_types.WaIncomingMessageEvent | MessageDict,
        options: _client_types.WaDownloadMediaOptions | None = None,
    ) -> bytes:
        """Buffer decrypted media into bytes (use only for small media)."""
        return bytes(await self.download(source, options))

    def request_media_reupload(
        self,
        source: _client_types.WaIncomingMessageEvent | WaMediaRetryRequest,
        options: WaRequestMediaReuploadOptions | None = None,
    ) -> asyncio.Future[WaMediaRetryResult]:
        """Ask the sender to re-upload expired media (joins in-flight requests)."""
        if not isinstance(source, _client_types.WaIncomingMessageEvent):
            return self._media_retry.request(source)
        key = source.key
        if key is None or not key.id or not key.remote_jid:
            raise ValueError(
                "requestMediaReupload event is missing key.remoteJid or key.id"
            )
        if key.is_newsletter:
            raise ValueError(
                "requestMediaReupload is not supported on newsletter messages"
            )
        message = source.message if isinstance(source.message, dict) else None
        payload = resolve_media_payload(message)
        if payload is None:
            raise ValueError("message has no downloadable media")
        return self._media_retry.request(
            WaMediaRetryRequest(
                message_id=key.id,
                chat_jid=key.remote_jid,
                media_key=bytes(payload.media_key),
                from_me=bool(key.from_me),
                participant=key.participant,
                timeout_ms=options.timeout_ms if options is not None else None,
            )
        )

    async def try_decrypt_addon(
        self, event: _client_types.WaIncomingMessageEvent
    ) -> None:
        """Decrypt an addon payload on ``event`` and emit the typed addon event."""
        message = event.message
        if not isinstance(message, dict):
            return
        try:
            proto_message = _message_to_proto(message)
        except Exception:
            return
        addon = identify_encrypted_addon(proto_message)
        if addon is None:
            return
        target_message_id = addon.target_message_key.id
        if not target_message_id:
            return
        parent = await resolve_parent_message_secret(
            target_message_id, self._message_secret_store, self._message_store
        )
        if parent is None:
            key = event.key
            context = {
                "id": key.id if key is not None else None,
                "targetId": target_message_id,
                "kind": addon.kind,
            }
            if unwrap_message(message).get("secretEncryptedMessage") is not None:
                self._logger.warn(
                    "addon parent message secret not found - enable the `messages` "
                    "mailbox to support decryption of secretEncryptedMessage "
                    "addons on arbitrary parents",
                    context,
                )
            else:
                self._logger.debug("addon parent message secret not found", context)
            return
        key = event.key
        if key is None:
            return
        raw_node = event.raw_node
        raw_attrs = raw_node.attrs if raw_node is not None else {}
        modification_sender_raw = key.participant or key.remote_jid
        if not modification_sender_raw:
            return
        modification_candidates = collect_unique_user_jids(
            raw_attrs.get("from") if key.from_me else None,
            modification_sender_raw,
            key.participant_alt,
            key.remote_jid_alt,
            raw_attrs.get("participant_pn"),
            raw_attrs.get("sender_pn"),
            raw_attrs.get("participant"),
            None if key.is_group else raw_attrs.get("from"),
        )
        key_parent_sender = resolve_addon_parent_sender_from_key(
            addon.target_message_key, bool(key.is_group)
        )
        parent_candidates = collect_unique_user_jids(
            key_parent_sender, parent.sender_jid
        )
        sender_pairs = build_addon_sender_pairs(
            parent_candidates=parent_candidates,
            modification_candidates=modification_candidates,
        )
        plaintext = decrypt_addon_payload_with_sender_fallback(
            message_secret=parent.secret,
            stanza_id=target_message_id,
            sender_pairs=sender_pairs,
            modification_type=addon.modification_type,
            ciphertext=addon.enc_payload,
            iv=addon.enc_iv,
        )
        decrypted = decode_addon_plaintext(addon.kind, plaintext)
        if decrypted.kind == "poll_vote" and isinstance(
            decrypted.payload, WAProto_pb2.Message.PollVoteMessage
        ):
            selected = list(decrypted.payload.selectedOptions)
            if len(selected) > 0:
                names = await resolve_poll_option_names(
                    [bytes(option) for option in selected],
                    target_message_id,
                    self._message_store,
                )
                if names is not None:
                    decrypted = replace(decrypted, selected_option_names=names)
        self._emit_addon(
            _client_types.WaIncomingAddonEvent(
                key=key,
                raw_node=raw_node,
                kind=cast(_client_types.WaAddonKind, addon.kind),
                target_message_id=target_message_id,
                decrypted=decrypted,
                raw=proto_message,
                offline=bool(event.offline),
            )
        )

    async def _dispatch_receipt(
        self,
        jid: str,
        ids: str | Sequence[str],
        options: WaSendReceiptOptions,
    ) -> None:
        id_list = [ids] if isinstance(ids, str) else list(ids)
        if len(id_list) == 0:
            raise ValueError("sendReceipt requires at least one message id")
        await self._message_dispatch.send_receipt(
            WaSendReceiptInput(
                to=jid,
                id=id_list[0],
                type=options.type,
                participant=options.participant,
                recipient=options.recipient,
                category=options.category,
                from_=options.from_,
                t=options.t,
                peer_participant_pn=options.peer_participant_pn,
                list_ids=tuple(id_list[1:]) if len(id_list) > 1 else None,
                content=options.content,
            )
        )


__all__ = [
    "MEDIA_UPLOAD_PATHS",
    "WaMediaRetryProtocol",
    "WaMediaUploadInput",
    "WaMediaUploadResult",
    "WaMessageCappingInfo",
    "WaMessageCappingType",
    "WaMessageCoordinator",
    "WaMessageCoordinatorDeps",
    "WaMessageDispatchProtocol",
    "WaMexQuerySocket",
    "WaPeerDataOperationProtocol",
    "WaReachoutTimelock",
    "WaRequestHistorySyncInput",
    "WaRequestHistorySyncResult",
    "WaRequestMediaReuploadOptions",
    "WaShareGroupHistoryInput",
    "WaShareGroupHistoryResult",
    "WaSyncSignalSessionOptions",
    "WaTrustedContactTokenProtocol",
    "WaUploadMediaOptions",
    "WaUploadMediaSource",
    "WaUploadMediaType",
]
