"""Retry replay service (mirrors ``src/retry/replay.ts``)."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

from zapy._auth.types import WaAuthCredentials
from zapy._infra.log import Logger
from zapy._message.client import WaEncryptedMessageInput
from zapy._message.crypto.icdc import IcdcMeta, inject_device_list_metadata
from zapy._message.encode.padding import unpad_pkcs7, write_random_pad_max16
from zapy._proto import WAProto_pb2
from zapy._protocol import defaults as _defaults
from zapy._protocol import jid as _jid
from zapy._protocol.message import WA_ADDRESSING_MODES
from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._retry.codec import decode_retry_replay_payload
from zapy._retry.types import (
    WaRetryEncryptedReplayPayload,
    WaRetryOpaqueNodeReplayPayload,
    WaRetryOutboundMessageRecord,
    WaRetryPlaintextReplayPayload,
)
from zapy._signal.types import SignalAddress
from zapy._transport.binary.decoder import decode_binary_node
from zapy._transport.node.builders.message import (
    GroupRetryMessageInput,
    build_group_retry_message_node,
    build_meta_node,
)
from zapy._transport.node.helpers import find_node_child
from zapy._transport.types import BinaryNode
from zapy._util.primitives import to_error

WaRetryResendResult = str
"""`resent` or `ineligible`."""


class RetryMessageClient(Protocol):
    """Message-send surface the replay service needs."""

    def send_encrypted(self, message_input: WaEncryptedMessageInput) -> Any: ...
    def send_message_node(self, node: BinaryNode) -> Any: ...


class RetrySignalProtocol(Protocol):
    """Signal-encrypt surface the replay service needs."""

    async def encrypt_message(
        self, address: SignalAddress, plaintext: bytes | bytearray
    ) -> Any: ...


class RetrySessionResolver(Protocol):
    """Session-ensure surface the replay service needs."""

    async def ensure_session(self, address: SignalAddress, jid: str) -> Any: ...


@dataclass
class WaRetryReplayServiceOptions:
    """Dependencies for :class:`WaRetryReplayService`."""

    logger: Logger
    message_client: RetryMessageClient
    signal_protocol: RetrySignalProtocol
    session_resolver: RetrySessionResolver
    get_current_credentials: Callable[[], WaAuthCredentials | None]
    is_mobile_primary: Callable[[], bool] | None = None
    resolve_user_icdc: Callable[[str], Awaitable[IcdcMeta | None]] | None = None
    resolve_privacy_token_node: Callable[[str], Awaitable[BinaryNode | None]] | None = (
        None
    )


async def _maybe_await(value: Any) -> None:
    """Await ``value`` when awaitable (sync clients return ``None``)."""
    if inspect.isawaitable(value):
        await value


def _wrap_device_sent_proto(
    message: WAProto_pb2.Message, destination_jid: str
) -> WAProto_pb2.Message:
    """Proto-level ``wrapDeviceSentMessage`` (mirrors ``device-sent.ts``)."""
    if not destination_jid or not destination_jid.strip():
        raise ValueError("device sent destinationJid must be a non-empty string")
    if message.HasField("deviceSentMessage"):
        return message
    wrapped = WAProto_pb2.Message()
    if not message.HasField("messageContextInfo"):
        wrapped.deviceSentMessage.destinationJid = destination_jid
        wrapped.deviceSentMessage.message.CopyFrom(message)
        return wrapped
    wrapped.messageContextInfo.CopyFrom(message.messageContextInfo)
    nested = WAProto_pb2.Message()
    nested.CopyFrom(message)
    nested.ClearField("messageContextInfo")
    wrapped.deviceSentMessage.destinationJid = destination_jid
    wrapped.deviceSentMessage.message.CopyFrom(nested)
    return wrapped


class WaRetryReplayService:
    """Replays stored outbound messages when a retry receipt arrives."""

    def __init__(self, options: WaRetryReplayServiceOptions) -> None:
        self._options = options

    async def resend_outbound_message(
        self,
        outbound: WaRetryOutboundMessageRecord,
        requester_jid: str,
        retry_count: int,
    ) -> str:
        """Resend ``outbound`` to ``requester_jid`` or report ineligibility."""
        payload = outbound.replay_payload
        if isinstance(payload, (bytes, bytearray)):
            decoded = decode_retry_replay_payload(bytes(payload))
        else:
            decoded = payload
        _address, _user_jid, normalized_requester_jid = _jid.parse_jid_full(
            requester_jid
        )
        if isinstance(decoded, WaRetryPlaintextReplayPayload):
            return await self._resend_plaintext_payload(
                outbound, decoded, requester_jid, retry_count
            )
        if isinstance(decoded, WaRetryEncryptedReplayPayload):
            return await self._resend_encrypted_payload(
                outbound, decoded, requester_jid, normalized_requester_jid, retry_count
            )
        assert isinstance(decoded, WaRetryOpaqueNodeReplayPayload)
        return await self._resend_opaque_payload(
            outbound, decoded, normalized_requester_jid
        )

    async def _resend_plaintext_payload(
        self,
        outbound: WaRetryOutboundMessageRecord,
        payload: WaRetryPlaintextReplayPayload,
        requester_jid: str,
        retry_count: int,
    ) -> str:
        _address, _user_jid, normalized = _jid.parse_jid_full(requester_jid)
        address = SignalAddress(
            user=_address[0],
            device=_address[2],
            server=_address[1] or _defaults.HOST_DOMAIN,
        )
        if _jid.is_group_or_broadcast_jid(payload.to):
            return await self._resend_group_plaintext_payload(
                outbound, payload, requester_jid, address, retry_count
            )
        try:
            payload_user_jid = _jid.to_user_jid(payload.to)
            requester_user_jid = _jid.to_user_jid(requester_jid)
        except ValueError:
            return "ineligible"
        requester_is_self = self._is_requester_current_account(requester_jid)
        if payload_user_jid != requester_user_jid and not requester_is_self:
            return "ineligible"
        plaintext = (
            await self._refresh_retry_plaintext(
                payload,
                wrap_as_device_sent=requester_is_self,
                include_recipient_icdc=True,
                log_context="direct",
            )
        ) or payload.plaintext
        await self._options.session_resolver.ensure_session(address, requester_jid)
        encrypted = await self._options.signal_protocol.encrypt_message(
            address, plaintext
        )
        device_identity = (
            self._resolve_signed_device_identity("direct")
            if encrypted.type == "pkmsg"
            else None
        )
        meta_node = (
            build_meta_node({"sender_intent": "hosted"})
            if _jid.is_hosted_device_jid(requester_jid)
            else None
        )
        privacy_token_node = (
            None
            if requester_is_self
            else await self._resolve_privacy_token(requester_jid)
        )
        await _maybe_await(
            self._options.message_client.send_encrypted(
                WaEncryptedMessageInput(
                    to=requester_jid,
                    type=payload.type,
                    enc_type=encrypted.type,
                    ciphertext=encrypted.ciphertext,
                    enc_count=retry_count,
                    id=outbound.message_id,
                    device_identity=device_identity,
                    meta_node=meta_node,
                    privacy_token_node=privacy_token_node,
                )
            )
        )
        return "resent"

    def _resolve_signed_device_identity(self, context: str) -> bytes | None:
        credentials = self._options.get_current_credentials()
        signed_identity = (
            credentials.signed_pre_identity if credentials is not None else None
        )
        if signed_identity is None:
            is_mobile_primary = self._options.is_mobile_primary
            if is_mobile_primary is None or not is_mobile_primary():
                self._options.logger.warn(
                    "retry request missing signed identity for pkmsg envelope",
                    {"context": context},
                )
            return None
        serialize = getattr(signed_identity, "SerializeToString", None)
        if callable(serialize):
            return bytes(serialize())
        return bytes(signed_identity)

    async def _resolve_privacy_token(self, requester_jid: str) -> BinaryNode | None:
        resolver = self._options.resolve_privacy_token_node
        if resolver is None:
            return None
        try:
            recipient_user_jid = _jid.to_user_jid(requester_jid)
        except ValueError:
            return None
        try:
            return await resolver(recipient_user_jid)
        except Exception as error:
            self._options.logger.warn(
                "retry resend privacy token resolution failed",
                {"to": recipient_user_jid, "message": str(to_error(error))},
            )
            return None

    async def _refresh_retry_plaintext(
        self,
        payload: WaRetryPlaintextReplayPayload,
        *,
        wrap_as_device_sent: bool,
        include_recipient_icdc: bool,
        log_context: str,
    ) -> bytes | None:
        if not wrap_as_device_sent and self._options.resolve_user_icdc is None:
            return None
        try:
            unpadded = unpad_pkcs7(payload.plaintext)
            decoded = WAProto_pb2.Message.FromString(bytes(unpadded))
            message = decoded
            changed = False
            if self._options.resolve_user_icdc is not None:
                credentials = self._options.get_current_credentials()
                me_jid = credentials.me_jid if credentials is not None else None
                me_user_jid = self._safe_user_jid(me_jid)
                recipient_user_jid = (
                    self._safe_user_jid(payload.to) if include_recipient_icdc else None
                )
                sender_icdc = (
                    await self._options.resolve_user_icdc(me_user_jid)
                    if me_user_jid is not None
                    else None
                )
                recipient_icdc = (
                    await self._options.resolve_user_icdc(recipient_user_jid)
                    if recipient_user_jid is not None
                    else None
                )
                injected = inject_device_list_metadata(
                    message, sender_icdc, recipient_icdc
                )
                if injected is not message:
                    message = injected
                    changed = True
            if wrap_as_device_sent and not message.HasField("deviceSentMessage"):
                message = _wrap_device_sent_proto(message, payload.to)
                changed = True
            if not changed:
                return None
            return write_random_pad_max16(bytes(message.SerializeToString()))
        except Exception as error:
            self._options.logger.warn(
                "retry request failed to refresh plaintext",
                {
                    "context": log_context,
                    "to": payload.to,
                    "message": str(to_error(error)),
                },
            )
            return None

    def _safe_user_jid(self, jid: str | None) -> str | None:
        if not jid:
            return None
        try:
            return _jid.to_user_jid(jid)
        except ValueError:
            return None

    async def _resend_group_plaintext_payload(
        self,
        outbound: WaRetryOutboundMessageRecord,
        payload: WaRetryPlaintextReplayPayload,
        requester_jid: str,
        requester_address: SignalAddress,
        retry_count: int,
    ) -> str:
        plaintext = (
            await self._refresh_retry_plaintext(
                payload,
                wrap_as_device_sent=self._is_requester_current_account(requester_jid),
                include_recipient_icdc=False,
                log_context="group",
            )
        ) or payload.plaintext
        encrypted = await self._options.signal_protocol.encrypt_message(
            requester_address, plaintext
        )
        device_identity = (
            self._resolve_signed_device_identity("group")
            if encrypted.type == "pkmsg"
            else None
        )
        is_status = _jid.is_status_broadcast_jid(payload.to)
        meta_attrs: dict[str, str] = {}
        if is_status:
            meta_attrs["status_setting"] = payload.status_setting or "contacts"
        if _jid.is_hosted_device_jid(requester_jid):
            meta_attrs["sender_intent"] = "hosted"
        meta_node = build_meta_node(meta_attrs) if meta_attrs else None
        retry_node = build_group_retry_message_node(
            GroupRetryMessageInput(
                to=payload.to,
                type=payload.type,
                id=outbound.message_id,
                requester_jid=requester_jid,
                addressing_mode=None
                if is_status
                else (
                    WA_ADDRESSING_MODES["LID"]
                    if requester_address.server == _defaults.LID_SERVER
                    else WA_ADDRESSING_MODES["PN"]
                ),
                enc_type=encrypted.type,
                ciphertext=encrypted.ciphertext,
                retry_count=retry_count,
                device_identity=device_identity,
                meta_node=meta_node,
            )
        )
        await _maybe_await(self._options.message_client.send_message_node(retry_node))
        return "resent"

    async def _resend_encrypted_payload(
        self,
        outbound: WaRetryOutboundMessageRecord,
        payload: WaRetryEncryptedReplayPayload,
        requester_jid: str,
        normalized_requester_jid: str,
        retry_count: int,
    ) -> str:
        if payload.enc_type == "skmsg":
            return "ineligible"
        if _jid.normalize_device_jid(payload.to) != normalized_requester_jid:
            return "ineligible"
        device_identity = (
            self._resolve_signed_device_identity("encrypted_replay")
            if payload.enc_type == "pkmsg"
            else None
        )
        meta_node = (
            build_meta_node({"sender_intent": "hosted"})
            if _jid.is_hosted_device_jid(requester_jid)
            else None
        )
        requester_is_self = self._is_requester_current_account(requester_jid)
        privacy_token_node = (
            None
            if requester_is_self
            else await self._resolve_privacy_token(requester_jid)
        )
        await _maybe_await(
            self._options.message_client.send_encrypted(
                WaEncryptedMessageInput(
                    to=requester_jid,
                    type=payload.type,
                    enc_type=payload.enc_type,
                    ciphertext=payload.ciphertext,
                    enc_count=retry_count,
                    id=outbound.message_id,
                    participant=payload.participant,
                    device_identity=device_identity,
                    meta_node=meta_node,
                    privacy_token_node=privacy_token_node,
                )
            )
        )
        return "resent"

    async def _resend_opaque_payload(
        self,
        outbound: WaRetryOutboundMessageRecord,
        payload: WaRetryOpaqueNodeReplayPayload,
        normalized_requester_jid: str,
    ) -> str:
        decoded = decode_binary_node(bytes(payload.node))
        if not self._is_opaque_replay_compatible(decoded, normalized_requester_jid):
            return "ineligible"
        if decoded.attrs.get("id") == outbound.message_id:
            replay_node = decoded
        else:
            replay_node = BinaryNode(
                tag=decoded.tag,
                attrs={**decoded.attrs, "id": outbound.message_id},
                content=decoded.content,
            )
        await _maybe_await(self._options.message_client.send_message_node(replay_node))
        return "resent"

    def _is_requester_current_account(self, requester_jid: str) -> bool:
        try:
            requester_user = _jid.to_user_jid(requester_jid)
        except ValueError:
            return False
        credentials = self._options.get_current_credentials()
        if credentials is None:
            return False
        if (
            credentials.me_jid
            and _jid.to_user_jid(credentials.me_jid) == requester_user
        ):
            return True
        return bool(
            credentials.me_lid
            and _jid.to_user_jid(credentials.me_lid) == requester_user
        )

    def _is_opaque_replay_compatible(
        self, node: BinaryNode, normalized_requester_jid: str
    ) -> bool:
        participants_node = find_node_child(node, WA_NODE_TAGS["PARTICIPANTS"])
        if participants_node is not None:
            content = (
                participants_node.content
                if isinstance(participants_node.content, list)
                else []
            )
            participant_node: BinaryNode | None = None
            participant_count = 0
            for child in content:
                if child.tag != "to":
                    continue
                participant_count += 1
                if participant_count > 1:
                    return False
                participant_node = child
            if participant_count != 1 or participant_node is None:
                return False
            participant_jid = participant_node.attrs.get("jid")
            if not participant_jid:
                return False
            return (
                _jid.normalize_device_jid(participant_jid) == normalized_requester_jid
            )
        if node.attrs.get("participant"):
            return (
                _jid.normalize_device_jid(str(node.attrs["participant"]))
                == normalized_requester_jid
            )
        if node.attrs.get("to"):
            return (
                _jid.normalize_device_jid(str(node.attrs["to"]))
                == normalized_requester_jid
            )
        return False
