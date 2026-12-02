"""Outbound message dispatch
(mirrors ``src/client/coordinators/WaMessageDispatchCoordinator.ts``).

Ported: the group-history audience/fanout plumbing
(:class:`WaGroupHistoryAudience`, :func:`restrict_group_history_targets`,
:func:`resolve_outbound_stanza_shape`), the addressing-mode/sender helpers,
outgoing message-id generation, per-user ICDC resolution, app-state sync-key
wiring and the thin forwards (``sync_signal_session``, ``send_receipt``).

Not yet ported: the signal-encrypting send pipeline (``send_message``,
``publish_*``, ``encrypt_*``, ``build_bot_sidecar_participant`` and the
chat-ephemeral resolvers). It needs ``OutboundRetryTracker`` (``zapy._retry``),
the message build/options flow owned by the message worker, and a
dict-to-proto encode step that nothing in ``zapy`` provides yet; those methods
raise :class:`NotImplementedError` until then.

JID helpers come from :mod:`zapy._protocol.jid` (:func:`normalize_device_jid`
and :func:`to_user_jid` keep their :mod:`zapy._message.messaging` import
path for now; the logic is identical).
"""

from __future__ import annotations

import struct
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol, TYPE_CHECKING

if TYPE_CHECKING:
    from zapy._client.coordinators.message import WaSyncSignalSessionOptions

from zapy._auth.types import WaAuthCredentials
from zapy._crypto.core.primitives import md5_bytes, sha256
from zapy._crypto.core.random import random_bytes
from zapy._infra.log import Logger
from zapy._protocol import defaults as _defaults
from zapy._protocol.jid import is_lid_jid, normalize_recipient_jid
from zapy._message.crypto.icdc import IcdcMeta, LocalIdentity, resolve_icdc_meta
from zapy._message.crypto.reporting_token import build_reporting_token_artifacts
from zapy._message.encode.content import (
    MessageDict,
    WaOutboundMessageAttrs,
    unwrap_message,
)
from zapy._message.messaging import (
    PromiseDedup,
    ServerClock,
    normalize_device_jid,
    to_user_jid,
)
from zapy._signal.session import parse_signal_address_from_jid
from zapy._message.messaging.group_metadata import GroupMetadataCache
from zapy._message.messaging.key_protocol import AppStateSyncKeyProtocol
from zapy._message.types import (
    WaEncryptedMessageInput,
    WaMessagePublishResult,
    WaSendMessageContent,
    WaSendReceiptInput,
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
        hint: dict[str, Any],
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

    async def send_message(
        self,
        to: str,
        content: WaSendMessageContent,
        options: dict[str, Any] | None = None,
    ) -> WaMessagePublishResult:
        """Send a message (not ported yet, see module docstring)."""
        raise NotImplementedError(
            "zapy._client.coordinators.message_dispatch.send_message: "
            "not ported yet, see PORTING_STATUS.md"
        )

    async def publish_message_node(
        self, node: BinaryNode, options: dict[str, Any] | None = None
    ) -> WaMessagePublishResult:
        """Publish a raw message node (not ported yet, see module docstring)."""
        raise NotImplementedError(
            "zapy._client.coordinators.message_dispatch.publish_message_node: "
            "not ported yet, see PORTING_STATUS.md"
        )

    async def publish_encrypted_message(
        self, message: WaEncryptedMessageInput, options: dict[str, Any] | None = None
    ) -> WaMessagePublishResult:
        """Publish a pre-encrypted message (not ported yet, see module docstring)."""
        raise NotImplementedError(
            "zapy._client.coordinators.message_dispatch.publish_encrypted_message: "
            "not ported yet, see PORTING_STATUS.md"
        )

    async def publish_signal_message(
        self, message: dict[str, Any], options: dict[str, Any] | None = None
    ) -> WaMessagePublishResult:
        """Publish a 1:1 Signal message (not ported yet, see module docstring)."""
        raise NotImplementedError(
            "zapy._client.coordinators.message_dispatch.publish_signal_message: "
            "not ported yet, see PORTING_STATUS.md"
        )

    async def publish_protocol_message_to_device(
        self,
        device_jid: str,
        protocol_message: MessageDict,
        message_id: str | None = None,
        push_priority: str | None = None,
    ) -> WaMessagePublishResult:
        """Publish a protocol message to one device (not ported yet)."""
        raise NotImplementedError(
            "zapy._client.coordinators.message_dispatch."
            "publish_protocol_message_to_device: not ported yet, see PORTING_STATUS.md"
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
