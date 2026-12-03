"""Outbound message dispatch
(mirrors ``src/client/coordinators/WaMessageDispatchCoordinator.ts``).

Ported: the group-history audience/fanout plumbing
(:class:`WaGroupHistoryAudience`, :func:`restrict_group_history_targets`,
:func:`resolve_outbound_stanza_shape`), the addressing-mode/sender helpers,
outgoing message-id generation, per-user ICDC resolution, app-state sync-key
wiring, the thin forwards (``sync_signal_session``, ``send_receipt``), and
the 1:1 signal-encrypting send pipeline (``send_message`` for direct chats,
``publish_message_node``, ``publish_encrypted_message``,
``publish_signal_message``, ``publish_protocol_message_to_device``).

Not yet ported: group sends (sender-key distribution), status and
broadcast-list publishes, the ``encrypt_*`` group-distribution helpers and
``build_bot_sidecar_participant``; those methods raise
:class:`NotImplementedError` until the sender-key manager flow lands.

JID helpers come from :mod:`zapy._protocol.jid` (:func:`normalize_device_jid`
and :func:`to_user_jid` keep their :mod:`zapy._message.messaging` import
path for now; the logic is identical).
"""

from __future__ import annotations

import asyncio
import base64
import inspect
import struct
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, is_dataclass
from typing import Any, Literal, Protocol, TYPE_CHECKING

if TYPE_CHECKING:
    from zapy._client.coordinators.message import WaSyncSignalSessionOptions

from google.protobuf.json_format import ParseDict

from zapy._auth.types import WaAuthCredentials
from zapy._client.types import WaSendMessageOptions
from zapy._crypto.core.primitives import md5_bytes, sha256
from zapy._crypto.core.random import random_bytes
from zapy._infra.log import Logger
from zapy._message.context_info import (
    WaSendContextInfo,
    WaSendContextResolveInput,
    apply_context_info,
    resolve_send_context_info,
)
from zapy._message.crypto import ensure_message_secret
from zapy._message.crypto.icdc import (
    IcdcMeta,
    LocalIdentity,
    inject_device_list_metadata,
    resolve_icdc_meta,
)
from zapy._message.crypto.reporting_token import build_reporting_token_artifacts
from zapy._message.encode.content import (
    MessageDict,
    WaOutboundMessageAttrs,
    is_send_addon_crypto_message,
    needs_secret_persistence,
    resolve_outbound_message_attrs,
    unwrap_message,
    wrap_as_view_once,
)
from zapy._message.encode.device_sent import wrap_device_sent_message
from zapy._message.encode.padding import unpad_pkcs7, write_random_pad_max16
from zapy._message.messaging import (
    PromiseDedup,
    ServerClock,
    is_group_jid,
    normalize_device_jid,
    to_user_jid,
)
from zapy._message.messaging.messages import (
    WaBuildMessageContext,
    assert_message_secret,
)
from zapy._signal.session import parse_signal_address_from_jid
from zapy._message.messaging.group_metadata import GroupMetadataCache
from zapy._message.messaging.key_protocol import AppStateSyncKeyProtocol
from zapy._message.types import (
    WaEncryptedMessageInput,
    WaMessagePublishOptions,
    WaMessagePublishResult,
    WaSendMessageContent,
    WaSendReceiptInput,
)
from zapy._proto import WAProto_pb2
from zapy._protocol import defaults as _defaults
from zapy._protocol.jid import (
    is_bot_jid,
    is_lid_jid,
    is_newsletter_jid,
    is_user_jid,
    normalize_recipient_jid,
)
from zapy._protocol.message import normalize_ephemeral_setting_seconds
from zapy._retry import (
    WaRetryEncryptedReplayPayload,
    WaRetryOpaqueNodeReplayPayload,
    WaRetryPlaintextReplayPayload,
)
from zapy._retry.tracker import OutboundRetryTrackHint
from zapy._signal.session.protocol import EncryptRequest, PrefetchedSession
from zapy._store.contracts.chat_metadata import WaChatMetadataSnapshot
from zapy._store.contracts.message_secret import WaMessageSecretEntry
from zapy._transport.binary.encoder import encode_binary_node
from zapy._transport.node.builders.message import (
    DirectMessageFanoutInput,
    EncryptedParticipant,
    build_button_addon_node,
    build_direct_message_fanout_node,
    build_meta_node,
)
from zapy._store.contracts.chat_metadata import WaChatMetadataStore
from zapy._store.contracts.device_list import WaDeviceListStore
from zapy._store.contracts.identity import WaIdentityStore
from zapy._store.contracts.message_secret import WaMessageSecretStore
from zapy._store.contracts.session import WaSessionStore
from zapy._store.contracts.signal import WaSignalStore
from zapy._store.contracts.thread import WaThreadStore
from zapy._transport.types import BinaryNode
from zapy._util.bytes import bytes_to_hex
from zapy._util.primitives import to_error

# Verbatim ``src/protocol/message.ts`` (stale-addressing nack code).
_STALE_GROUP_ADDRESSING_MODE = 466

_INITIATOR_CHANGED_IN_CHAT = WAProto_pb2.DisappearingMode.Initiator.Value(
    "CHANGED_IN_CHAT"
)
_TRIGGER_CHAT_SETTING = WAProto_pb2.DisappearingMode.Trigger.Value("CHAT_SETTING")
_EDIT_MESSAGE_TYPE = WAProto_pb2.Message.ProtocolMessage.Type.Value("MESSAGE_EDIT")

#: ``WaSendMessageOptions`` (snake_case) to normalized send dict (camelCase).
_SEND_OPTION_ATTRS: tuple[tuple[str, str], ...] = (
    ("id", "id"),
    ("expected_identity", "expectedIdentity"),
    ("context_info", "contextInfo"),
    ("quote", "quote"),
    ("forward", "forward"),
    ("mentions", "mentions"),
    ("expiration_seconds", "expirationSeconds"),
    ("ephemeral_setting_timestamp", "ephemeralSettingTimestamp"),
    ("disappearing_mode_trigger", "disappearingModeTrigger"),
    ("disable_group_ephemeral_auto_inject", "disableGroupEphemeralAutoInject"),
    ("disable_direct_ephemeral_auto_inject", "disableDirectEphemeralAutoInject"),
    ("custom_nodes", "customNodes"),
    ("view_once", "viewOnce"),
    ("edit_key", "editKey"),
    ("message_secret", "messageSecret"),
    ("additional_attributes", "additionalAttributes"),
)

_CONTEXT_INFO_OPTION_ATTRS: tuple[str, ...] = (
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


async def _maybe_await_result(value: Any) -> Any:
    """Await ``value`` when it is awaitable, else return it unchanged."""
    if inspect.isawaitable(value):
        return await value
    return value


def _normalize_send_options_dict(
    options: dict[str, Any] | WaSendMessageOptions | None,
) -> dict[str, Any]:
    """Normalize send options to a camelCase dict (mirrors the TS shape)."""
    if options is None:
        return {}
    if isinstance(options, dict):
        return dict(options)
    normalized: dict[str, Any] = {}
    for snake, camel in _SEND_OPTION_ATTRS:
        value = getattr(options, snake, None)
        if value is not None:
            normalized[camel] = value
    return normalized


def _normalize_publish_options(
    options: WaMessagePublishOptions | Mapping[str, Any] | None,
) -> WaMessagePublishOptions | None:
    """Coerce publish options (None, dataclass, or snake/camel dict)."""
    if options is None or isinstance(options, WaMessagePublishOptions):
        return options
    if not isinstance(options, Mapping):
        raise ValueError(
            "invalid message publish options: "
            f"{type(options).__name__} (expected mapping)"
        )
    known: dict[str, Any] = {}
    for snake, camel in (
        ("ack_timeout_ms", "ackTimeoutMs"),
        ("max_attempts", "maxAttempts"),
        ("retry_delay_ms", "retryDelayMs"),
    ):
        raw = options.get(snake, options.get(camel))
        if raw is not None:
            known[snake] = raw
    unknown = [
        key
        for key in options
        if key
        not in (
            "ack_timeout_ms",
            "ackTimeoutMs",
            "max_attempts",
            "maxAttempts",
            "retry_delay_ms",
            "retryDelayMs",
        )
    ]
    if unknown:
        raise ValueError(
            "invalid message publish options: "
            f"unknown fields {', '.join(sorted(str(key) for key in unknown))}"
        )
    return WaMessagePublishOptions(**known)


def _normalize_send_content(
    content: WaSendMessageContent,
) -> tuple[str | MessageDict, Any | None]:
    """Split send content into builder input plus content-level context info."""
    if isinstance(content, str):
        return content, None
    if isinstance(content, dict):
        return content, content.get("contextInfo")
    if is_dataclass(content) and not isinstance(content, type):
        # DEVIATION: the TS input is a plain object; the facade passes
        # dataclasses (``WaSendTextMessage``, ...). ``asdict`` yields the
        # dict shape the builder guards match (``type``/``text``/...).
        builder_input: MessageDict = asdict(content)
        return builder_input, getattr(content, "context_info", None)
    raise ValueError(f"invalid message content: {type(content).__name__}")


def _coerce_context_info(value: Any) -> WaSendContextInfo | None:
    """Coerce an options-level context to :class:`WaSendContextInfo`."""
    if value is None or isinstance(value, WaSendContextInfo):
        return value
    if isinstance(value, Mapping):
        known = {key: value[key] for key in _CONTEXT_INFO_OPTION_ATTRS if key in value}
        return WaSendContextInfo(**known)
    raise ValueError(
        "invalid send contextInfo: "
        f"{type(value).__name__} (expected WaSendContextInfo or mapping)"
    )


def _json_safe_message(value: Any) -> Any:
    """Convert bytes to base64 strings so a dict survives ``ParseDict``."""
    if isinstance(value, dict):
        return {key: _json_safe_message(item) for key, item in value.items()}
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode("ascii")
    if isinstance(value, (list, tuple)):
        return [_json_safe_message(item) for item in value]
    return value


def _message_dict_to_proto(message: MessageDict) -> WAProto_pb2.Message:
    """Encode a message dict to a proto (bytes fields ride base64)."""
    proto_message = ParseDict(_json_safe_message(message), WAProto_pb2.Message())
    if not isinstance(proto_message, WAProto_pb2.Message):
        raise ValueError("message proto encode produced no message")
    return proto_message


def _resolve_edit_target(edit_key: Any) -> tuple[str | None, str | None, int | None]:
    """Split an edit key into ``(id, participant, timestamp_ms)``."""
    if edit_key is None:
        return None, None, None
    if isinstance(edit_key, Mapping):
        raw_node = edit_key.get("rawNode")
        if isinstance(raw_node, Mapping):
            key = raw_node.get("key")
            nested: Any = key if isinstance(key, Mapping) else edit_key
        else:
            key = edit_key.get("key")
            nested = key if isinstance(key, Mapping) else edit_key
        edit_id = nested.get("id")
        participant = nested.get("participant")
        timestamp = nested.get("timestampMs", nested.get("timestamp_ms"))
        timestamp_ms = (
            int(timestamp)
            if isinstance(timestamp, (int, float)) and timestamp >= 0
            else None
        )
        return (
            str(edit_id) if edit_id is not None else None,
            str(participant) if participant is not None else None,
            timestamp_ms,
        )
    edit_id = getattr(edit_key, "id", None)
    participant = getattr(edit_key, "participant", None)
    timestamp = getattr(
        edit_key, "timestamp_ms", getattr(edit_key, "timestampMs", None)
    )
    timestamp_ms = (
        int(timestamp)
        if isinstance(timestamp, (int, float)) and timestamp >= 0
        else None
    )
    return (
        str(edit_id) if edit_id is not None else None,
        str(participant) if participant is not None else None,
        timestamp_ms,
    )


@dataclass(frozen=True, slots=True)
class WaGroupHistoryAudience:
    """Membership split behind a group-history share, in the group's addressing mode."""

    history_receivers: tuple[str, ...] = ()
    non_history_receivers: tuple[str, ...] = ()
    unknown_jids: tuple[str, ...] = ()
    requested_self: bool = False
    addressing_mode: Literal["pn", "lid"] = "pn"


@dataclass(frozen=True, slots=True)
class WaOutgoingMessageEvent:
    """Outbound decrypted message event (``message_send`` emission)."""

    to: str
    id: str | None = None
    message: MessageDict | None = None


class OutboundRetryTracker(Protocol):
    """Tracks publishes for later retry-replay (mirrors ``OutboundRetryTracker``)."""

    async def track(
        self,
        hint: OutboundRetryTrackHint,
        publish: Callable[[], Awaitable[WaMessagePublishResult]],
    ) -> WaMessagePublishResult: ...


class WaMessageDispatchCoordinator:
    """Encrypts and publishes outbound messages (1:1 fanout and group sender key)."""

    def __init__(self, options: WaMessageDispatchOptions) -> None:
        self._deps = options
        self._icdc_dedup = PromiseDedup()
        self._privacy_token_dedup = PromiseDedup()
        self._distribution_dedup = PromiseDedup()
        self._server_clock = options.server_clock
        self._mobile_message_id_format = options.mobile_message_id_format or (
            lambda: False
        )

    async def resolve_group_history_audience(
        self, group_jid: str, requested_jids: list[str]
    ) -> WaGroupHistoryAudience:
        """Split group members into history receivers and the rest."""
        participants = await self._deps.group_metadata_cache.resolve_participant_users(
            group_jid
        )
        me_jid = self._require_current_me_jid("shareGroupHistory")
        addressing_mode = self.resolve_group_addressing_mode(
            list(participants), group_jid
        )
        me_user_jid = to_user_jid(
            self.resolve_sender_for_addressing_mode(addressing_mode, me_jid)
        )
        pending: set[str] = set()
        for requested in requested_jids:
            pending.add(to_user_jid(normalize_recipient_jid(requested)))
        history_receivers: list[str] = []
        non_history_receivers: list[str] = []
        for participant in participants:
            participant_user_jid = to_user_jid(participant)
            if participant_user_jid == me_user_jid:
                continue
            if participant_user_jid in pending:
                pending.discard(participant_user_jid)
                history_receivers.append(participant_user_jid)
            else:
                non_history_receivers.append(participant_user_jid)
        requested_self = me_user_jid in pending
        pending.discard(me_user_jid)
        return WaGroupHistoryAudience(
            history_receivers=tuple(history_receivers),
            non_history_receivers=tuple(non_history_receivers),
            unknown_jids=tuple(pending),
            requested_self=requested_self,
            addressing_mode=addressing_mode,
        )

    def resolve_group_addressing_mode(
        self, participant_user_jids: list[str], group_jid: str
    ) -> Literal["pn", "lid"]:
        """Return ``lid`` when any member is LID-addressed, else ``pn``."""
        for participant in participant_user_jids:
            if is_lid_jid(participant):
                return "lid"
        self._deps.logger.trace(
            "group addressing mode resolved to pn (default)",
            {"groupJid": group_jid, "participants": len(participant_user_jids)},
        )
        return "pn"

    def resolve_outgoing_secret_sender_jid(self) -> str:
        """Parent-author JID stored with an outgoing message secret."""
        credentials = self._deps.get_current_credentials()
        me_lid = credentials.me_lid if credentials else None
        if me_lid and "@" in me_lid:
            try:
                return to_user_jid(me_lid)
            except ValueError as error:
                self._deps.logger.trace(
                    "ignoring malformed me lid jid",
                    {"meLid": me_lid, "message": str(to_error(error))},
                )
        me_jid = credentials.me_jid if credentials else None
        if me_jid and "@" in me_jid:
            try:
                return to_user_jid(me_jid)
            except ValueError as error:
                self._deps.logger.trace(
                    "ignoring malformed me jid",
                    {"meJid": me_jid, "message": str(to_error(error))},
                )
        return ""

    def resolve_sender_for_addressing_mode(
        self, addressing_mode: Literal["pn", "lid"], me_jid: str
    ) -> str:
        """Sender JID matching the group's addressing mode."""
        if addressing_mode == "lid":
            credentials = self._deps.get_current_credentials()
            me_lid = credentials.me_lid if credentials else None
            if me_lid and "@" in me_lid:
                try:
                    return normalize_device_jid(me_lid)
                except ValueError as error:
                    self._deps.logger.trace(
                        "ignoring malformed me lid jid",
                        {"meLid": me_lid, "message": str(to_error(error))},
                    )
        return normalize_device_jid(me_jid)

    async def with_resolved_message_id(self, options: dict[str, Any]) -> dict[str, Any]:
        """Return ``options`` with a generated ``id`` when it lacks a blank-free one."""
        normalized_id = options.get("id")
        if isinstance(normalized_id, str) and normalized_id.strip():
            if normalized_id == normalized_id.strip():
                return options
            return {**options, "id": normalized_id.strip()}
        return {**options, "id": await self.generate_outgoing_message_id()}

    async def generate_outgoing_message_id(self) -> str:
        """Generate an outgoing stanza id (mobile hex or ``3EB0``-prefixed hash)."""
        try:
            me_user_jid = to_user_jid(self._require_current_me_jid("sendMessage"))
            if self._mobile_message_id_format():
                timestamp_bytes = struct.pack(">Q", int(time.time() * 1000))
                digest = md5_bytes(
                    timestamp_bytes + me_user_jid.encode("utf-8") + random_bytes(16)
                )
                mutable = bytearray(digest)
                mutable[0] = 0xAC
                return bytes_to_hex(mutable).upper()
            timestamp_bytes = struct.pack(">Q", int(time.time()))
            digest = sha256(
                timestamp_bytes + me_user_jid.encode("utf-8") + random_bytes(8)
            )
            return f"3EB0{bytes_to_hex(digest[:9]).upper()}"
        except Exception as error:
            self._deps.logger.warn(
                "failed to generate message id, falling back to random",
                {"message": str(to_error(error))},
            )
            if self._mobile_message_id_format():
                fallback = bytearray(random_bytes(16))
                fallback[0] = 0xAC
                return bytes_to_hex(fallback).upper()
            return f"3EB0{bytes_to_hex(random_bytes(8)).upper()}"

    async def resolve_user_icdc(
        self,
        user_jid: str,
        local_identity: LocalIdentity | None = None,
    ) -> IcdcMeta | None:
        """Resolve the ICDC metadata for one side of a device fanout."""
        suffix = "1" if local_identity is not None else "0"
        return await self._icdc_dedup.run(
            f"icdc:{user_jid}:{suffix}",
            lambda: self._resolve_user_icdc_inner(user_jid, local_identity),
        )

    async def _resolve_user_icdc_inner(
        self,
        user_jid: str,
        local_identity: LocalIdentity | None,
    ) -> IcdcMeta | None:
        try:
            snapshots = await self._deps.device_list_store.get_user_devices_batch(
                [user_jid]
            )
            snapshot = snapshots[0] if snapshots else None
            if snapshot is None or len(snapshot.device_jids) == 0:
                return None
            return await resolve_icdc_meta(
                snapshot.device_jids,
                self._deps.identity_store,
                snapshot.updated_at_ms,
                local_identity,
                self._deps.get_icdc_hash_length()
                if self._deps.get_icdc_hash_length is not None
                else None,
            )
        except Exception as error:
            self._deps.logger.trace(
                "icdc resolution failed",
                {"userJid": user_jid, "message": str(to_error(error))},
            )
            return None

    async def request_app_state_sync_keys(self, key_ids: list[bytes]) -> Sequence[str]:
        """Request app-state sync keys by id."""
        return await self._deps.app_state_sync_key_protocol.request_keys(key_ids)

    async def send_app_state_sync_key_share(
        self,
        to_device_jid: str,
        keys: list[Any],
        missing_key_ids: list[bytes] | None = None,
    ) -> None:
        """Share app-state sync keys with one device."""
        await self._deps.app_state_sync_key_protocol.send_key_share(
            to_device_jid, keys, missing_key_ids or []
        )

    async def mutate_group_metadata_cache_from_group_event(self, event: Any) -> None:
        """Apply a group event to the cached group metadata."""
        task = self._deps.group_metadata_cache.mutate_from_group_event(event)
        await task

    async def sync_signal_session(
        self,
        jid: str,
        options: WaSyncSignalSessionOptions | None = None,
    ) -> None:
        """Ensure a Signal session for a 1:1 JID, optionally dropping the old one."""
        force = options.force if options is not None else False
        reason_identity = options.reason_identity if options is not None else False
        address = parse_signal_address_from_jid(jid)
        if address.server == _defaults.GROUP_SERVER:
            raise ValueError("syncSignalSession supports only direct chats")
        if force or reason_identity:
            await self._deps.session_store.delete_session(address)
        await self._deps.session_resolver.ensure_session(
            address, jid, None, reason_identity
        )

    async def send_receipt(self, receipt: WaSendReceiptInput) -> None:
        """Send a message receipt via the message client."""
        await self._deps.message_client.send_receipt(receipt)

    def try_build_reporting_token_artifacts(
        self,
        message: MessageDict,
        stanza_id: str | None,
        sender_user_jid: str,
        remote_jid: str,
        context: str,
        message_bytes: bytes | bytearray | None = None,
    ) -> Any | None:
        """Build reporting-token artifacts, or ``None`` on any failure."""
        if not stanza_id:
            return None
        try:
            # DEVIATION: synchronous; the TS version awaits only because its
            # hkdf/hmac helpers are async. The dict message is converted to
            # proto via the standard JSON mapping (camelCase names match).
            from google.protobuf.json_format import ParseDict

            from zapy._proto import WAProto_pb2

            proto_message = ParseDict(message, WAProto_pb2.Message())
            return build_reporting_token_artifacts(
                message=proto_message,
                stanza_id=stanza_id,
                sender_user_jid=sender_user_jid,
                remote_jid=remote_jid,
                message_bytes=message_bytes,
            )
        except Exception as error:
            self._deps.logger.warn(
                "failed to generate reporting token",
                {
                    "context": context,
                    "id": stanza_id,
                    "remoteJid": remote_jid,
                    "message": str(to_error(error)),
                },
            )
            return None

    def get_encoded_signed_device_identity(self) -> bytes | None:
        """Encoded signed device identity, or ``None`` when not registered."""
        credentials = self._deps.get_current_credentials()
        signed_identity = credentials.signed_pre_identity if credentials else None
        if signed_identity is None:
            return None
        if isinstance(signed_identity, (bytes, bytearray)):
            return bytes(signed_identity)
        serialize = getattr(signed_identity, "SerializeToString", None)
        if callable(serialize):
            return bytes(serialize())
        return None

    def _require_current_me_jid(self, context: str) -> str:
        credentials = self._deps.get_current_credentials()
        me_jid = credentials.me_jid if credentials else None
        if me_jid:
            return me_jid
        raise ValueError(f"{context} requires registered meJid")

    def _current_me_lid(self) -> str | None:
        """This account's LID, or ``None`` when not a string."""
        credentials = self._deps.get_current_credentials()
        me_lid = credentials.me_lid if credentials else None
        return me_lid if isinstance(me_lid, str) else None

    def _require_dep(self, name: str) -> Any:
        """Return an optional ``Any`` dependency, raising when missing."""
        value: Any = getattr(self._deps, name)
        if value is None:
            raise ValueError(f"sendMessage requires the {name} dependency")
        return value

    async def _send_newsletter_message(
        self,
        recipient_jid: str,
        content: WaSendMessageContent,
        opts: dict[str, Any],
    ) -> WaMessagePublishResult:
        """Delegate a newsletter send with quote/compat-checked context."""
        sender = self._deps.send_newsletter_message
        if sender is None:
            raise ValueError(
                "newsletter sendMessage requires sendNewsletterMessage dependency"
            )
        _, content_level = _normalize_send_content(content)
        newsletter_ctx = resolve_send_context_info(
            WaSendContextResolveInput(
                content_level=content_level
                if isinstance(content_level, WaSendContextInfo)
                else _coerce_context_info(content_level),
                options_level=_coerce_context_info(opts.get("contextInfo")),
                quote=opts.get("quote"),
                forward=opts.get("forward"),
                mentions=opts.get("mentions"),
            )
        )
        unsupported: list[str] = []
        if newsletter_ctx is not None:
            if newsletter_ctx.quoted_message_id is not None:
                unsupported.append("quote")
            if newsletter_ctx.mentioned_jids:
                unsupported.append("mentions")
            if newsletter_ctx.is_spoiler is True:
                unsupported.append("isSpoiler")
            if (
                newsletter_ctx.group_subject is not None
                or newsletter_ctx.parent_group_jid is not None
            ):
                unsupported.append("group invite reply (groupSubject/parentGroupJid)")
        if unsupported:
            raise ValueError(
                "newsletter sends do not support: " + ", ".join(unsupported)
            )
        send_options = await self.with_resolved_message_id(opts)
        outcome = await _maybe_await_result(
            sender(recipient_jid, content, send_options, newsletter_ctx)
        )
        if isinstance(outcome, WaMessagePublishResult):
            return outcome
        raise ValueError("newsletter send did not return a publish result")

    async def _build_and_resolve_id(
        self,
        content_input: str | MessageDict,
        recipient_jid: str,
        opts: dict[str, Any],
    ) -> tuple[Any, dict[str, Any]]:
        """Build the message while resolving the outgoing stanza id."""
        build_task = self._require_dep("build_message_content")(
            content_input, WaBuildMessageContext(to=recipient_jid)
        )
        id_task = self.with_resolved_message_id(opts)
        built, send_options = await asyncio.gather(build_task, id_task)
        return built, send_options

    async def _resolve_direct_recipient_lid(self, user_jid: str) -> str:
        """LID-addressed recipient for a 1:1 send (PN passthrough when unknown)."""
        if is_lid_jid(user_jid):
            return user_jid
        pair = await self._require_dep("signal_device_sync").resolve_user_jid_pair(
            user_jid
        )
        lid_jid = getattr(pair, "lid_jid", None)
        if isinstance(lid_jid, str) and lid_jid:
            return lid_jid
        return user_jid

    async def _resolve_peer_recipient_pn(
        self, recipient_user_jid: str, direct_recipient_jid: str
    ) -> str | None:
        """Cross-reference PN for a LID-addressed 1:1 send, else ``None``."""
        if not is_lid_jid(direct_recipient_jid):
            return None
        if is_user_jid(recipient_user_jid):
            return recipient_user_jid
        pair = await self._require_dep("signal_device_sync").resolve_user_jid_pair(
            direct_recipient_jid
        )
        pn_jid = getattr(pair, "pn_jid", None)
        return pn_jid if isinstance(pn_jid, str) and pn_jid else None

    async def _merge_ephemeral_context(
        self,
        recipient_jid: str,
        direct_recipient_jid: str,
        opts: dict[str, Any],
    ) -> WaSendContextInfo | None:
        """Merge chat disappearing settings under explicit send options."""
        explicit = _coerce_context_info(opts.get("contextInfo"))
        explicit_fields = (
            {
                name: getattr(explicit, name)
                for name in _CONTEXT_INFO_OPTION_ATTRS
                if getattr(explicit, name) is not None
            }
            if explicit is not None
            else {}
        )
        # Groups raise NotImplementedError before this runs; the group flag is
        # kept for the day the sender-key flow lands.
        disabled = (
            opts.get("disableDirectEphemeralAutoInject")
            if not is_group_jid(recipient_jid)
            else opts.get("disableGroupEphemeralAutoInject")
        )
        auto_fields: dict[str, Any] = {}
        if not disabled:
            auto_fields = await self._resolve_chat_ephemeral(direct_recipient_jid)
        merged = {**auto_fields, **explicit_fields}
        if not merged:
            return None
        return WaSendContextInfo(**merged)

    async def _resolve_chat_ephemeral(self, recipient_jid: str) -> dict[str, Any]:
        """Disappearing-message fields for one recipient, or ``{}`` when unset.

        Group expirations come from the group metadata cache; 1:1 chats fall
        back to the durable thread record on a cold metadata miss. A failing
        store degrades the send to no ephemeral fields instead of rejecting
        it (the store is opt-in persistence, not a send dependency).
        """
        if is_group_jid(recipient_jid):
            try:
                settings = (
                    await self._deps.group_metadata_cache.resolve_ephemeral_settings(
                        recipient_jid
                    )
                )
            except Exception as error:
                self._deps.logger.debug(
                    "chat metadata lookup failed, sending without ephemeral fields",
                    {"jid": recipient_jid, "message": str(to_error(error))},
                )
                return {}
            if settings is None or settings.expiration_seconds <= 0:
                return {}
            fields: dict[str, Any] = {
                "expiration_seconds": settings.expiration_seconds,
                "disappearing_mode_initiator": _INITIATOR_CHANGED_IN_CHAT,
            }
            if settings.trigger is not None:
                fields["disappearing_mode_trigger"] = settings.trigger
            return fields
        try:
            chat = await self._deps.chat_metadata_store.get_chat_metadata(recipient_jid)
            if chat is None:
                thread = await self._deps.thread_store.get_by_jid(recipient_jid)
                expiration = thread.ephemeral_expiration if thread is not None else None
                expiration_value = expiration if expiration is not None else 0
                setting_timestamp = (
                    thread.ephemeral_setting_timestamp if thread is not None else None
                )
                snapshot = WaChatMetadataSnapshot(
                    chat_jid=recipient_jid,
                    ephemeral_expiration=expiration_value,
                    ephemeral_setting_timestamp=setting_timestamp
                    if expiration_value > 0
                    else None,
                    updated_at_ms=int(time.time() * 1000),
                )
                await self._deps.chat_metadata_store.upsert_chat_metadata(snapshot)
                chat = snapshot
        except Exception as error:
            self._deps.logger.debug(
                "chat metadata lookup failed, sending without ephemeral fields",
                {"jid": recipient_jid, "message": str(to_error(error))},
            )
            return {}
        expiration = chat.ephemeral_expiration
        if expiration is None or expiration <= 0:
            return {}
        stored = chat.ephemeral_setting_timestamp
        direct_fields: dict[str, Any] = {
            "expiration_seconds": expiration,
            "disappearing_mode_initiator": _INITIATOR_CHANGED_IN_CHAT,
            "disappearing_mode_trigger": _TRIGGER_CHAT_SETTING,
        }
        if stored is not None:
            direct_fields["ephemeral_setting_timestamp"] = (
                normalize_ephemeral_setting_seconds(stored)
            )
        return direct_fields

    def _apply_edit_wrapper(
        self, message: MessageDict, recipient_jid: str, opts: dict[str, Any]
    ) -> MessageDict:
        """Wrap ``message`` in a ``MESSAGE_EDIT`` protocol message when asked."""
        edit_id, edit_participant, edit_timestamp = _resolve_edit_target(
            opts.get("editKey")
        )
        if edit_id is None:
            return message
        key: MessageDict = {
            "remoteJid": recipient_jid,
            "fromMe": True,
            "id": edit_id,
        }
        if edit_participant is not None:
            key["participant"] = edit_participant
        return {
            "protocolMessage": {
                "type": _EDIT_MESSAGE_TYPE,
                "key": key,
                "editedMessage": message,
                "timestampMs": edit_timestamp
                if edit_timestamp is not None
                else self._server_clock_now_ms(),
            }
        }

    def _server_clock_now_ms(self) -> int:
        """Current time in ms from the server clock."""
        return self._server_clock.now_ms()

    def _apply_message_secret_override(
        self, message: MessageDict, opts: dict[str, Any]
    ) -> MessageDict:
        """Attach an explicit ``options.messageSecret`` to the message."""
        secret = opts.get("messageSecret")
        if secret is None:
            return message
        context = dict(message.get("messageContextInfo") or {})
        context["messageSecret"] = assert_message_secret(
            secret, "options.messageSecret"
        )
        return {**message, "messageContextInfo": context}

    async def _persist_outgoing_secret(
        self,
        proto_message: WAProto_pb2.Message,
        message: MessageDict,
        stanza_id: Any | None,
        recipient_jid: str,
    ) -> None:
        """Persist the outgoing message secret for polls/events/bots (or all)."""
        raw_secret = bytes(proto_message.messageContextInfo.messageSecret)
        if (
            not raw_secret
            or not isinstance(stanza_id, str)
            or not stanza_id
            or (
                not self._deps.persist_all_message_secrets
                and not needs_secret_persistence(message)
            )
        ):
            return
        try:
            await self._deps.message_secret_store.set(
                stanza_id,
                WaMessageSecretEntry(
                    secret=raw_secret,
                    sender_jid=self.resolve_outgoing_secret_sender_jid(),
                ),
            )
        except Exception as error:
            self._deps.logger.warn(
                "failed to persist outgoing message secret",
                {
                    "id": stanza_id,
                    "to": recipient_jid,
                    "message": str(to_error(error)),
                },
            )

    async def _resolve_sender_icdc_for_publish(
        self, me_jid: str, me_user_jid: str
    ) -> IcdcMeta | None:
        """Sender ICDC metadata for a protocol-message publish."""
        try:
            reg_info = await self._deps.signal_store.get_registration_info()
        except Exception as error:
            self._deps.logger.trace(
                "icdc registration lookup failed",
                {"message": str(to_error(error))},
            )
            return None
        local_pub_key = (
            reg_info.identity_key_pair.pub_key if reg_info is not None else None
        )
        local_identity = (
            LocalIdentity(
                address=parse_signal_address_from_jid(me_jid),
                pub_key=bytes(local_pub_key),
            )
            if local_pub_key is not None
            else None
        )
        return await self.resolve_user_icdc(me_user_jid, local_identity)

    def _assemble_custom_nodes(
        self, attrs: WaOutboundMessageAttrs, opts: dict[str, Any]
    ) -> list[BinaryNode]:
        """Meta/biz companions plus caller custom nodes for one send."""
        custom_nodes: list[BinaryNode] = []
        meta_attrs = attrs.get("metaAttrs")
        if meta_attrs:
            custom_nodes.append(
                build_meta_node({key: str(value) for key, value in meta_attrs.items()})
            )
        button_addon_kind = attrs.get("buttonAddonKind")
        if button_addon_kind is not None:
            custom_nodes.append(build_button_addon_node(button_addon_kind))
        extra = opts.get("customNodes")
        if extra is not None:
            nodes = list(extra) if isinstance(extra, (list, tuple)) else [extra]
            for node in nodes:
                if not isinstance(node, BinaryNode):
                    raise ValueError(
                        "send customNodes must be BinaryNode entries, got "
                        f"{type(node).__name__}"
                    )
                custom_nodes.append(node)
        return custom_nodes

    async def _publish_direct_fanout(
        self,
        *,
        recipient_jid: str,
        message: MessageDict,
        plaintext: bytes,
        stanza_type: str,
        mediatype: str | None,
        edit: str | None,
        decrypt_fail: str | None,
        custom_nodes: list[BinaryNode],
        send_options: dict[str, Any],
        peer_recipient_pn: str | None,
    ) -> WaMessagePublishResult:
        """Encrypt for every fanout device and publish the 1:1 ``<message>``."""
        me_jid = self._require_current_me_jid("sendMessage")
        me_lid = self._current_me_lid()
        fanout_resolver = self._require_dep("fanout_resolver")
        self_device_jid = fanout_resolver.resolve_self_device_jid_for_recipient(
            recipient_jid, me_jid, me_lid
        )
        device_jids = list(
            await fanout_resolver.resolve_direct_fanout_device_jids(
                recipient_jid, self_device_jid
            )
        )
        targets: list[tuple[str, str, str]] = []
        for device_jid in device_jids:
            targets.append(
                (
                    device_jid,
                    to_user_jid(device_jid),
                    normalize_device_jid(device_jid),
                )
            )
        recipient_user_jid = to_user_jid(recipient_jid)
        me_user_jid = to_user_jid(self_device_jid)
        self._deps.logger.trace(
            "wa client publish signal fanout",
            {"to": recipient_jid, "devices": len(device_jids), "type": stanza_type},
        )
        expected_identity_raw = send_options.get("expectedIdentity")
        expected_identity: bytes | None = (
            bytes(expected_identity_raw)
            if isinstance(expected_identity_raw, (bytes, bytearray))
            else None
        )
        expected_by_jid: dict[str, bytes] = {}
        if expected_identity is not None:
            for _, user_jid, normalized in targets:
                if user_jid == recipient_user_jid:
                    expected_by_jid[normalized] = expected_identity
        resolved = await self._deps.session_resolver.ensure_sessions_batch(
            device_jids, expected_by_jid or None
        )
        resolved_by_jid = {
            normalize_device_jid(target.jid): target for target in resolved
        }
        live: list[tuple[str, str, str]] = []
        dropped_secondary: list[str] = []
        for jid, user_jid, normalized in targets:
            if normalized in resolved_by_jid:
                live.append((jid, user_jid, normalized))
                continue
            if user_jid == recipient_user_jid and normalized == user_jid:
                self._deps.logger.error(
                    "direct fanout dropping primary recipient device "
                    "without signal session",
                    {"to": recipient_jid, "device": jid},
                )
            else:
                dropped_secondary.append(jid)
        if dropped_secondary:
            self._deps.logger.warn(
                "direct fanout dropping secondary devices without signal session",
                {
                    "to": recipient_jid,
                    "droppedCount": len(dropped_secondary),
                    "totalExpected": len(targets),
                    "sample": dropped_secondary[:3],
                },
            )
        if not live:
            raise ValueError("direct fanout missing signal sessions for all targets")
        has_self_device = any(user_jid == me_user_jid for _, user_jid, _ in live)
        self_plaintext: bytes | None = None
        if has_self_device:
            self_plaintext = write_random_pad_max16(
                _message_dict_to_proto(
                    wrap_device_sent_message(message, recipient_user_jid)
                ).SerializeToString()
            )
        encrypt_requests: list[EncryptRequest] = []
        prefetched: list[PrefetchedSession] = []
        for jid, user_jid, normalized in live:
            resolved_target = resolved_by_jid[normalized]
            body = (
                self_plaintext
                if self_plaintext is not None and user_jid == me_user_jid
                else plaintext
            )
            encrypt_requests.append(
                EncryptRequest(
                    address=resolved_target.address,
                    plaintext=body,
                    expected_identity=expected_identity
                    if user_jid == recipient_user_jid
                    else None,
                )
            )
            prefetched.append(
                PrefetchedSession(
                    address=resolved_target.address,
                    session=resolved_target.session,
                )
            )
        encrypted = await self._deps.signal_protocol.encrypt_messages_batch(
            encrypt_requests, prefetched
        )
        participants = [
            EncryptedParticipant(
                jid=live[index][0],
                enc_type=entry.type,
                ciphertext=bytes(entry.ciphertext),
            )
            for index, entry in enumerate(encrypted)
        ]
        device_identity = (
            self.get_encoded_signed_device_identity()
            if any(participant.enc_type == "pkmsg" for participant in participants)
            else None
        )
        reporting = self.try_build_reporting_token_artifacts(
            message,
            send_options.get("id") if isinstance(send_options.get("id"), str) else None,
            me_user_jid,
            recipient_user_jid,
            "direct_fanout",
            unpad_pkcs7(plaintext),
        )
        privacy_token_node: BinaryNode | None = None
        if not is_bot_jid(recipient_jid):
            try:
                resolved_token = await _maybe_await_result(
                    self._deps.resolve_privacy_token_node(recipient_user_jid)
                )
                privacy_token_node = (
                    resolved_token if isinstance(resolved_token, BinaryNode) else None
                )
            except Exception as error:
                self._deps.logger.warn(
                    "privacy token resolution failed",
                    {"to": recipient_user_jid, "message": str(to_error(error))},
                )
        fanout_custom_nodes = list(custom_nodes)
        reporting_node = (
            reporting.node if reporting is not None and reporting.node else None
        )
        if reporting_node is not None:
            fanout_custom_nodes.append(reporting_node)
        if privacy_token_node is not None:
            fanout_custom_nodes.append(privacy_token_node)
        message_node = build_direct_message_fanout_node(
            DirectMessageFanoutInput(
                to=recipient_jid,
                type=stanza_type,
                participants=participants,
                id=send_options.get("id")
                if isinstance(send_options.get("id"), str)
                else None,
                edit=edit,
                device_identity=device_identity,
                custom_nodes=fanout_custom_nodes,
                mediatype=mediatype,
                decrypt_fail=decrypt_fail,
                peer_recipient_pn=peer_recipient_pn,
                additional_attributes=send_options.get("additionalAttributes")
                if isinstance(send_options.get("additionalAttributes"), dict)
                else None,
            )
        )
        replay_payload = WaRetryPlaintextReplayPayload(
            mode="plaintext",
            to=recipient_jid,
            type=stanza_type,
            plaintext=plaintext,
        )

        async def _publish() -> WaMessagePublishResult:
            outcome = await _maybe_await_result(
                self._deps.message_client.publish_node(message_node, None)
            )
            if isinstance(outcome, WaMessagePublishResult):
                return outcome
            raise ValueError("message publish did not return a publish result")

        stanza_id = send_options.get("id")
        stanza_id_hint = stanza_id if isinstance(stanza_id, str) else None
        result = await self._deps.retry_tracker.track(
            OutboundRetryTrackHint(
                message_id_hint=message_node.attrs.get("id") or stanza_id_hint,
                to_jid=recipient_jid,
                replay_payload=replay_payload,
                eligible_requester_device_jids=tuple(device_jids),
            ),
            _publish,
        )
        if not isinstance(result, WaMessagePublishResult):
            raise ValueError("message publish did not return a publish result")
        self._deps.on_direct_message_sent(recipient_user_jid)
        return result

    async def send_message(
        self,
        to: str,
        content: WaSendMessageContent,
        options: dict[str, Any] | WaSendMessageOptions | None = None,
    ) -> WaMessagePublishResult:
        """Build, encrypt and publish one message (direct chats only for now).

        Newsletter recipients delegate to ``send_newsletter_message``; group
        recipients need the sender-key flow and raise :class:`NotImplementedError`.
        """
        opts = _normalize_send_options_dict(options)
        recipient_jid = normalize_recipient_jid(to)
        if is_newsletter_jid(recipient_jid):
            return await self._send_newsletter_message(recipient_jid, content, opts)
        content_input, content_level = _normalize_send_content(content)
        is_addon_crypto = is_send_addon_crypto_message(content_input)
        if is_addon_crypto:
            send_options = await self.with_resolved_message_id(opts)
            me_jid_for_addon = self._require_current_me_jid("sendMessage")
            built = await self._require_dep("build_message_content")(
                content_input,
                WaBuildMessageContext(
                    to=recipient_jid,
                    outgoing_stanza_id=send_options.get("id"),
                    me_jid=to_user_jid(me_jid_for_addon),
                ),
            )
        else:
            built, send_options = await self._build_and_resolve_id(
                content_input, recipient_jid, opts
            )
        built_message = built.message
        if not isinstance(built_message, dict):
            raise ValueError("message build produced no message")
        is_group = is_group_jid(recipient_jid)
        if is_group:
            raise NotImplementedError(
                "zapy._client.coordinators.message_dispatch.send_message: "
                "group sends need the sender-key flow, see PORTING_STATUS.md"
            )
        direct_recipient_jid = await self._resolve_direct_recipient_lid(
            to_user_jid(recipient_jid)
        )
        options_ctx = await self._merge_ephemeral_context(
            recipient_jid, direct_recipient_jid, opts
        )
        ctx = resolve_send_context_info(
            WaSendContextResolveInput(
                content_level=content_level
                if isinstance(content_level, WaSendContextInfo)
                else _coerce_context_info(content_level),
                options_level=options_ctx,
                quote=opts.get("quote"),
                forward=opts.get("forward"),
                mentions=opts.get("mentions"),
                target_jid=recipient_jid,
                me_lid=self._current_me_lid(),
            )
        )
        message = apply_context_info(built_message, ctx) if ctx else built_message
        if opts.get("viewOnce"):
            message = wrap_as_view_once(message)
        message = self._apply_edit_wrapper(message, recipient_jid, opts)
        message = self._apply_message_secret_override(message, opts)
        if self._deps.emit_message_send is not None:
            try:
                self._deps.emit_message_send(
                    WaOutgoingMessageEvent(
                        to=recipient_jid, id=send_options.get("id"), message=message
                    )
                )
            except Exception as error:
                self._deps.logger.debug(
                    "message_send emit failed", {"message": str(to_error(error))}
                )
        proto_message = ensure_message_secret(_message_dict_to_proto(message))
        await self._persist_outgoing_secret(
            proto_message, message, send_options.get("id"), recipient_jid
        )
        me_jid_for_icdc = self._require_current_me_jid("sendMessage")
        sender_icdc, recipient_icdc = await asyncio.gather(
            self._resolve_sender_icdc_for_publish(
                me_jid_for_icdc, to_user_jid(me_jid_for_icdc)
            ),
            self.resolve_user_icdc(to_user_jid(recipient_jid)),
        )
        proto_with_icdc = inject_device_list_metadata(
            proto_message, sender_icdc, recipient_icdc
        )
        plaintext = write_random_pad_max16(proto_with_icdc.SerializeToString())
        outbound_attrs = resolve_outbound_message_attrs(message)
        shape = resolve_outbound_stanza_shape(outbound_attrs, is_group)
        custom_nodes = self._assemble_custom_nodes(outbound_attrs, opts)
        peer_recipient_pn = await self._resolve_peer_recipient_pn(
            to_user_jid(recipient_jid), direct_recipient_jid
        )
        result = await self._publish_direct_fanout(
            recipient_jid=direct_recipient_jid,
            message=message,
            plaintext=plaintext,
            stanza_type=str(shape["type"]),
            mediatype=shape["mediatype"],
            edit=outbound_attrs.get("edit"),
            decrypt_fail=outbound_attrs.get("decryptFail"),
            custom_nodes=custom_nodes,
            send_options=send_options,
            peer_recipient_pn=peer_recipient_pn,
        )
        upload = built.upload
        if upload is not None:
            return WaMessagePublishResult(
                id=result.id,
                attempts=result.attempts,
                ack_node=result.ack_node,
                ack=result.ack,
                upload=upload,
            )
        return result

    async def publish_message_node(
        self,
        node: BinaryNode,
        options: WaMessagePublishOptions | Mapping[str, Any] | None = None,
    ) -> WaMessagePublishResult:
        """Publish a raw ``<message>`` node through the retry tracker."""
        publish_options = _normalize_publish_options(options)
        self._deps.logger.trace(
            "wa client publish message node",
            {
                "tag": node.tag,
                "type": node.attrs.get("type"),
                "to": node.attrs.get("to"),
            },
        )
        replay_payload = WaRetryOpaqueNodeReplayPayload(
            mode="opaque_node", node=encode_binary_node(node)
        )

        async def _publish() -> WaMessagePublishResult:
            outcome = await _maybe_await_result(
                self._deps.message_client.publish_node(node, publish_options)
            )
            if isinstance(outcome, WaMessagePublishResult):
                return outcome
            raise ValueError("message publish did not return a publish result")

        return await self._deps.retry_tracker.track(
            OutboundRetryTrackHint(
                message_id_hint=node.attrs.get("id"),
                to_jid=node.attrs.get("to"),
                replay_payload=replay_payload,
            ),
            _publish,
        )

    async def publish_encrypted_message(
        self,
        message: WaEncryptedMessageInput,
        options: WaMessagePublishOptions | Mapping[str, Any] | None = None,
    ) -> WaMessagePublishResult:
        """Publish a pre-encrypted message through the retry tracker."""
        publish_options = _normalize_publish_options(options)
        self._deps.logger.trace(
            "wa client publish encrypted message",
            {"to": message.to, "type": message.type, "encType": message.enc_type},
        )
        replay_payload = WaRetryEncryptedReplayPayload(
            mode="encrypted",
            to=message.to,
            type=message.type if message.type is not None else "text",
            enc_type=message.enc_type,
            ciphertext=bytes(message.ciphertext),
            participant=message.participant,
        )

        async def _publish() -> WaMessagePublishResult:
            outcome = await _maybe_await_result(
                self._deps.message_client.publish_encrypted(message, publish_options)
            )
            if isinstance(outcome, WaMessagePublishResult):
                return outcome
            raise ValueError("message publish did not return a publish result")

        return await self._deps.retry_tracker.track(
            OutboundRetryTrackHint(
                message_id_hint=message.id,
                to_jid=message.to,
                replay_payload=replay_payload,
                eligible_requester_device_jids=(message.to,),
            ),
            _publish,
        )

    async def publish_signal_message(
        self, message: dict[str, Any], options: dict[str, Any] | None = None
    ) -> WaMessagePublishResult:
        """Encrypt one plaintext for a 1:1 chat and publish it.

        ``message`` carries ``plaintext`` (bytes, required) plus the TS
        ``WaSignalMessagePublishInput`` fields (``id``, ``type``,
        ``category``, ``pushPriority``, ``participant``, ``deviceFanout``,
        ``expectedIdentity``, ``metaNode``). Group JIDs raise
        :class:`ValueError` (use the sender-key flow instead).
        """
        # DEVIATION: the TS resolves the session JID through
        # ``canonicalizeOwnAccountJid`` for hosted accounts; nothing in
        # ``zapy`` provides that yet, so the session is ensured for ``to``.
        self._require_current_me_jid("publishSignalMessage")
        recipient = message.get("to")
        if not isinstance(recipient, str) or not recipient:
            raise ValueError("publishSignalMessage requires a recipient jid")
        session_jid = recipient
        address = parse_signal_address_from_jid(session_jid)
        if address.server == _defaults.GROUP_SERVER:
            raise ValueError(
                "publishSignalMessage currently supports only direct chats; "
                "use the sender-key flow for groups"
            )
        plaintext_raw = message.get("plaintext")
        if not isinstance(plaintext_raw, (bytes, bytearray)):
            raise ValueError("publishSignalMessage requires bytes plaintext")
        expected_identity = message.get("expectedIdentity")
        if expected_identity is not None and not isinstance(
            expected_identity, (bytes, bytearray)
        ):
            raise ValueError("publishSignalMessage expectedIdentity must be bytes")
        self._deps.logger.trace(
            "wa client publish signal message",
            {"to": recipient, "sessionJid": session_jid, "type": message.get("type")},
        )
        padded = write_random_pad_max16(bytes(plaintext_raw))
        await self._deps.session_resolver.ensure_session(
            address,
            session_jid,
            bytes(expected_identity) if expected_identity is not None else None,
        )
        encrypted = await self._deps.signal_protocol.encrypt_message(
            address,
            padded,
            bytes(expected_identity) if expected_identity is not None else None,
        )
        message_type = message.get("type")
        device_identity = (
            self.get_encoded_signed_device_identity()
            if encrypted.type == "pkmsg"
            else None
        )
        meta_node = message.get("metaNode")
        publish_input = WaEncryptedMessageInput(
            to=recipient,
            enc_type=encrypted.type,
            ciphertext=bytes(encrypted.ciphertext),
            id=message.get("id") if isinstance(message.get("id"), str) else None,
            type=message_type if isinstance(message_type, str) else None,
            category=message.get("category")
            if isinstance(message.get("category"), str)
            else None,
            push_priority=message.get("pushPriority")
            if isinstance(message.get("pushPriority"), str)
            else None,
            participant=message.get("participant")
            if isinstance(message.get("participant"), str)
            else None,
            device_fanout=message.get("deviceFanout")
            if isinstance(message.get("deviceFanout"), str)
            else None,
            device_identity=device_identity,
            meta_node=meta_node if isinstance(meta_node, BinaryNode) else None,
        )
        replay_payload = WaRetryPlaintextReplayPayload(
            mode="plaintext",
            to=recipient,
            type=message_type if isinstance(message_type, str) else "text",
            plaintext=padded,
        )
        publish_options = _normalize_publish_options(
            options if isinstance(options, Mapping) else None
        )

        async def _publish() -> WaMessagePublishResult:
            outcome = await _maybe_await_result(
                self._deps.message_client.publish_encrypted(
                    publish_input, publish_options
                )
            )
            if isinstance(outcome, WaMessagePublishResult):
                return outcome
            raise ValueError("message publish did not return a publish result")

        return await self._deps.retry_tracker.track(
            OutboundRetryTrackHint(
                message_id_hint=publish_input.id,
                to_jid=recipient,
                replay_payload=replay_payload,
                eligible_requester_device_jids=(recipient,),
            ),
            _publish,
        )

    async def publish_protocol_message_to_device(
        self,
        device_jid: str,
        protocol_message: MessageDict,
        message_id: str | None = None,
        push_priority: str | None = None,
    ) -> WaMessagePublishResult:
        """Publish a protocol message to one device (app-state key shares)."""
        me_jid = self._require_current_me_jid("sendMessage")
        me_user_jid = to_user_jid(me_jid)
        sender_icdc = await self._resolve_sender_icdc_for_publish(me_jid, me_user_jid)
        wrapped = {"protocolMessage": protocol_message}
        proto_message = _message_dict_to_proto(wrapped)
        if sender_icdc is not None:
            proto_message = inject_device_list_metadata(
                proto_message, sender_icdc, None
            )
        return await self.publish_signal_message(
            {
                "to": device_jid,
                "plaintext": bytes(proto_message.SerializeToString()),
                "id": message_id,
                "type": "text",
                "category": "peer",
                "pushPriority": push_priority if push_priority is not None else "high",
                "metaNode": build_meta_node({"appdata": "default"}),
            }
        )

    async def publish_status_message(
        self,
        message: MessageDict,
        recipients: list[str],
        status_setting: str | None = None,
        options: dict[str, Any] | None = None,
    ) -> WaMessagePublishResult:
        """Publish a status message (not ported yet, see module docstring)."""
        raise NotImplementedError(
            "zapy._client.coordinators.message_dispatch.publish_status_message: "
            "not ported yet, see PORTING_STATUS.md"
        )

    async def publish_broadcast_list_message(
        self, list_jid: str, message: MessageDict, recipients: list[str]
    ) -> WaMessagePublishResult:
        """Publish a broadcast-list message (not ported yet, see module docstring)."""
        raise NotImplementedError(
            "zapy._client.coordinators.message_dispatch."
            "publish_broadcast_list_message: not ported yet, see PORTING_STATUS.md"
        )


@dataclass(frozen=True, slots=True)
class WaMessageDispatchOptions:
    """Injected dependencies of :class:`WaMessageDispatchCoordinator`."""

    logger: Logger
    group_metadata_cache: GroupMetadataCache
    app_state_sync_key_protocol: AppStateSyncKeyProtocol
    session_resolver: Any
    message_client: Any
    retry_tracker: OutboundRetryTracker
    signal_protocol: Any
    signal_store: WaSignalStore
    session_store: WaSessionStore
    identity_store: WaIdentityStore
    device_list_store: WaDeviceListStore
    thread_store: WaThreadStore
    chat_metadata_store: WaChatMetadataStore
    message_secret_store: WaMessageSecretStore
    get_current_credentials: Callable[[], WaAuthCredentials | None]
    resolve_privacy_token_node: Callable[[str], Awaitable[BinaryNode | None]]
    on_direct_message_sent: Callable[[str], None]
    server_clock: ServerClock
    emit_message_send: Callable[[WaOutgoingMessageEvent], None] | None = None
    persist_all_message_secrets: bool = False
    mobile_message_id_format: Callable[[], bool] | None = None
    get_icdc_hash_length: Callable[[], int | None] | None = None
    fanout_resolver: Any | None = None
    build_message_content: Any | None = None
    sender_key_manager: Any | None = None
    signal_device_sync: Any | None = None
    send_newsletter_message: Any | None = None


def resolve_outbound_stanza_shape(
    attrs: WaOutboundMessageAttrs, is_group: bool
) -> dict[str, str | None]:
    """Resolve the stanza ``type`` and ``enc.mediatype`` of an outbound message.

    A ``<biz>`` companion rides a type=text stanza with no mediatype, except on
    a group list: there the server nacks with 479 (SMAX_INVALID) unless
    type=media, mediatype=list and ``<biz><list>`` travel together.
    """
    button_addon_kind = attrs.get("buttonAddonKind")
    flattens_for_addon = button_addon_kind is not None and not (
        is_group and button_addon_kind == "list"
    )
    if flattens_for_addon:
        return {"type": "text", "mediatype": None}
    mediatype = attrs.get("mediatype")
    return {"type": attrs["typeAttr"], "mediatype": mediatype}


def restrict_group_history_targets(
    message: MessageDict,
    participant_user_jids: list[str],
    sender_jid: str,
    on_dropped: Callable[[list[str], int], None] | None = None,
) -> list[str]:
    """Narrow a group's participant list to a history bundle's receivers.

    Returns the full list for every other message. Receivers must be written
    in the group's addressing mode; raises when no receiver matches a current
    member (sending to the sender's own devices alone counts as no match).
    """
    history_bundle = unwrap_message(message).get("messageHistoryBundle")
    receivers: list[str] = []
    if isinstance(history_bundle, dict):
        metadata = history_bundle.get("messageHistoryMetadata")
        if isinstance(metadata, dict):
            raw_receivers = metadata.get("historyReceivers")
            if isinstance(raw_receivers, list):
                receivers = [r for r in raw_receivers if isinstance(r, str)]
    if not receivers:
        return participant_user_jids
    pending: set[str] = set()
    for receiver in receivers:
        try:
            pending.add(to_user_jid(receiver))
        except ValueError:
            pending.add(receiver)
    sender_user_jid = to_user_jid(sender_jid)
    targets: list[str] = []
    matched_receivers = 0
    for participant in participant_user_jids:
        participant_user_jid = to_user_jid(participant)
        if participant_user_jid in pending:
            pending.discard(participant_user_jid)
            matched_receivers += 1
            targets.append(participant)
        elif participant_user_jid == sender_user_jid:
            targets.append(participant)
    if pending and on_dropped is not None:
        on_dropped(sorted(pending), len(receivers))
    if matched_receivers == 0:
        raise ValueError("group history bundle resolved no receivers in the group")
    return targets
