"""Low-level message-publishing client (mirrors ``src/message/WaMessageClient.ts``).

TEMPORARY (sibling layers not yet ported): the ack predicates below are verbatim
ports of ``src/message/primitives/ack.ts`` and
:func:`_build_outbound_receipt_node` is a verbatim port of the ``'outbound'``
branch of ``buildReceiptNode`` in ``src/transport/node/builders/global.ts``.
They move to ``zapy._message.primitives`` / the transport builders once those
land; the call sites already match the canonical shapes.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from zapy._infra.log import Logger
from zapy._message.messaging import (
    MESSAGE_ACK_TIMEOUT_MS,
    MESSAGE_MAX_ATTEMPTS,
    MESSAGE_RETRY_DELAY_MS,
    WA_ADDRESSING_MODES,
    WA_MESSAGE_TAGS,
    WA_MESSAGE_TYPES,
    WA_RETRYABLE_ACK_CODES,
    WA_RETRYABLE_PUBLISH_ERROR_RE,
)
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int, to_error


def is_ack_or_receipt_node(node: BinaryNode) -> bool:
    """Return ``True`` for ``<ack>`` and ``<receipt>`` publish responses."""
    return node.tag == WA_MESSAGE_TAGS["ACK"] or node.tag == WA_MESSAGE_TAGS["RECEIPT"]


def is_negative_ack_node(node: BinaryNode) -> bool:
    """Return ``True`` for error acks (``<error>`` or ``type``/``class`` error)."""
    if node.tag == WA_MESSAGE_TAGS["ERROR"]:
        return True
    if node.tag != WA_MESSAGE_TAGS["ACK"]:
        return False
    if node.attrs.get("error"):
        return True
    ack_type = node.attrs.get("type")
    ack_class = node.attrs.get("class")
    return (
        ack_type == WA_MESSAGE_TYPES["ACK_TYPE_ERROR"]
        or ack_class == WA_MESSAGE_TYPES["ACK_CLASS_ERROR"]
    )


def is_retryable_negative_ack(node: BinaryNode) -> bool:
    """Return ``True`` when a negative ack is worth retrying (wait/retry/5xx)."""
    code = node.attrs.get("code")
    if code and code in WA_RETRYABLE_ACK_CODES:
        return True
    ack_type = node.attrs.get("type")
    return ack_type in ("wait", "retry", "timeout")


def describe_ack_node(node: BinaryNode) -> str:
    """Render a compact ``tag id type class code error`` ack description."""
    description = f"tag={node.tag}"
    node_id = node.attrs.get("id")
    node_type = node.attrs.get("type")
    ack_class = node.attrs.get("class")
    code = node.attrs.get("code")
    error = node.attrs.get("error")
    if node_id:
        description += f" id={node_id}"
    if node_type:
        description += f" type={node_type}"
    if ack_class:
        description += f" class={ack_class}"
    if code:
        description += f" code={code}"
    if error:
        description += f" error={error}"
    return description


def _build_list_items_node(ids: Sequence[str]) -> BinaryNode | None:
    if len(ids) < 2:
        return None
    items = [BinaryNode(tag="item", attrs={"id": item_id}) for item_id in ids[1:]]
    return BinaryNode(tag="list", attrs={}, content=items)


def _build_outbound_receipt_node(
    *,
    id: str,
    to: str,
    type: str | None = None,
    participant: str | None = None,
    recipient: str | None = None,
    category: str | None = None,
    from_jid: str | None = None,
    t: str | None = None,
    peer_participant_pn: str | None = None,
    list_ids: Sequence[str] | None = None,
    content: Sequence[BinaryNode] | None = None,
) -> BinaryNode:
    """Build an outbound ``<receipt>`` stanza (delivery/read/played/etc.)."""
    attrs: dict[str, str] = {"id": id, "to": to}
    if type is not None:
        attrs["type"] = type
    if participant is not None:
        attrs["participant"] = participant
    if recipient is not None:
        attrs["recipient"] = recipient
    if category is not None:
        attrs["category"] = category
    if from_jid is not None:
        attrs["from"] = from_jid
    if t is not None:
        attrs["t"] = t
    if peer_participant_pn is not None:
        attrs["peer_participant_pn"] = peer_participant_pn
    children: list[BinaryNode] = list(content) if content else []
    list_node = _build_list_items_node(list_ids) if list_ids else None
    if list_node is not None:
        children.append(list_node)
    return BinaryNode(
        tag=WA_MESSAGE_TAGS["RECEIPT"],
        attrs=attrs,
        content=children if children else None,
    )


@dataclass(frozen=True, slots=True)
class WaMessagePublishOptions:
    """Retry/timeout knobs for one ``publish_node`` call (all optional)."""

    ack_timeout_ms: float | None = None
    max_attempts: int | None = None
    retry_delay_ms: float | None = None


@dataclass(frozen=True, slots=True)
class WaMessageAckMetadata:
    """Ack metadata extracted from the server publish response."""

    refresh_lid: bool = False
    t: str | None = None
    sync: str | None = None
    phash: str | None = None
    addressing_mode: str | None = None
    count: int | None = None
    error: int | None = None


@dataclass(frozen=True, slots=True)
class WaMessageUploadInfo:
    """CDN location of an uploaded media payload backing a sent message."""

    url: str = ""
    direct_path: str = ""
    file_sha256: bytes = b""
    file_length: int = 0
    metadata_url: str | None = None


@dataclass(frozen=True, slots=True)
class WaMessagePublishResult:
    """Server ack for a published ``<message>`` stanza plus send metadata."""

    id: str = ""
    attempts: int = 0
    ack_node: BinaryNode | None = None
    ack: WaMessageAckMetadata = field(default_factory=WaMessageAckMetadata)
    upload: WaMessageUploadInfo | None = None


@dataclass(frozen=True, slots=True)
class WaEncryptedMessageInput:
    """Pre-encrypted message envelope published as one ``<message>`` stanza."""

    to: str = ""
    enc_type: str = "msg"
    ciphertext: bytes = b""
    device_identity: bytes | None = None
    addressing_mode: str | None = None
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
    """One outbound ``<receipt>`` stanza (delivery/read/played/etc.)."""

    to: str = ""
    id: str = ""
    type: str | None = None
    participant: str | None = None
    recipient: str | None = None
    category: str | None = None
    from_jid: str | None = None
    t: str | None = None
    peer_participant_pn: str | None = None
    list_ids: tuple[str, ...] | None = None
    content: tuple[BinaryNode, ...] | None = None


class MessagePublishNackError(ValueError):
    """Negative publish ack, carrying whether retrying is worthwhile."""

    def __init__(self, message: str, retryable: bool) -> None:
        super().__init__(message)
        self.retryable = retryable


SendNodeFn = Callable[[BinaryNode], None]
QueryNodeFn = Callable[[BinaryNode, float | None], BinaryNode]


class WaMessageClient:
    """Publishes pre-built message/receipt nodes with ack handling and retry."""

    def __init__(
        self,
        *,
        logger: Logger,
        send_node: SendNodeFn,
        query: QueryNodeFn,
        default_ack_timeout_ms: float = MESSAGE_ACK_TIMEOUT_MS,
        default_max_attempts: int = MESSAGE_MAX_ATTEMPTS,
        default_retry_delay_ms: float = MESSAGE_RETRY_DELAY_MS,
    ) -> None:
        self._logger = logger
        self._send_node = send_node
        self._query = query
        self._default_ack_timeout_ms = default_ack_timeout_ms
        self._default_max_attempts = default_max_attempts
        self._default_retry_delay_ms = default_retry_delay_ms

    def publish_node(
        self,
        node: BinaryNode,
        options: WaMessagePublishOptions | None = None,
    ) -> WaMessagePublishResult:
        """Publish ``<message>`` and await its ack, retrying retryable nacks."""
        if node.tag != WA_MESSAGE_TAGS["MESSAGE"]:
            raise ValueError(f"invalid node tag for message publish: {node.tag}")

        opts = options or WaMessagePublishOptions()
        ack_timeout_ms = (
            opts.ack_timeout_ms
            if opts.ack_timeout_ms is not None
            else self._default_ack_timeout_ms
        )
        max_attempts = (
            opts.max_attempts
            if opts.max_attempts is not None
            else self._default_max_attempts
        )
        retry_delay_ms = (
            opts.retry_delay_ms
            if opts.retry_delay_ms is not None
            else self._default_retry_delay_ms
        )
        if ack_timeout_ms < 1 or max_attempts < 1 or retry_delay_ms < 0:
            raise ValueError("invalid message publish options")

        last_error: Exception | None = None
        for attempt in range(1, int(max_attempts) + 1):
            try:
                self._logger.debug(
                    "message publish attempt",
                    {
                        "attempt": attempt,
                        "maxAttempts": max_attempts,
                        "to": node.attrs.get("to"),
                        "type": node.attrs.get("type"),
                        "id": node.attrs.get("id"),
                    },
                )
                ack_node = self._query(node, ack_timeout_ms)
                ack_id = ack_node.attrs.get("id")
                if not ack_id:
                    raise ValueError("message publish ack node missing id")
                if not is_ack_or_receipt_node(ack_node):
                    raise ValueError(
                        f"unexpected publish response: {describe_ack_node(ack_node)}"
                    )
                if is_negative_ack_node(ack_node):
                    raise MessagePublishNackError(
                        f"negative publish ack: {describe_ack_node(ack_node)}",
                        is_retryable_negative_ack(ack_node),
                    )
                if attempt > 1:
                    self._logger.info(
                        "message publish acknowledged after retry",
                        {
                            "id": ack_id,
                            "tag": ack_node.tag,
                            "type": ack_node.attrs.get("type"),
                            "phash": ack_node.attrs.get("phash"),
                            "addressingMode": ack_node.attrs.get("addressing_mode"),
                            "attempts": attempt,
                        },
                    )
                else:
                    self._logger.trace(
                        "message publish acknowledged",
                        {
                            "id": ack_id,
                            "tag": ack_node.tag,
                            "type": ack_node.attrs.get("type"),
                            "phash": ack_node.attrs.get("phash"),
                            "addressingMode": ack_node.attrs.get("addressing_mode"),
                        },
                    )
                return WaMessagePublishResult(
                    id=ack_id,
                    attempts=attempt,
                    ack_node=ack_node,
                    ack=self._extract_ack_metadata(ack_node),
                )
            except Exception as error:  # noqa: BLE001 - retry semantics need all errors
                last_error = to_error(error)
                nack_retryable = (
                    error.retryable
                    if isinstance(error, MessagePublishNackError)
                    else False
                )
                can_retry = attempt < max_attempts and (
                    self._is_retryable_publish_error(last_error) or nack_retryable
                )
                if can_retry:
                    self._logger.debug(
                        "message publish attempt failed, will retry",
                        {
                            "attempt": attempt,
                            "maxAttempts": max_attempts,
                            "nackRetryable": nack_retryable,
                            "message": last_error.args[0]
                            if last_error.args
                            else str(last_error),
                        },
                    )
                    time.sleep(retry_delay_ms * attempt / 1_000)
                    continue
                self._logger.warn(
                    "message publish attempt failed",
                    {
                        "attempt": attempt,
                        "maxAttempts": max_attempts,
                        "nackRetryable": nack_retryable,
                        "message": last_error.args[0]
                        if last_error.args
                        else str(last_error),
                    },
                )
                raise last_error from error

        raise last_error or ValueError("message publish failed")

    def publish_encrypted(
        self,
        message_input: WaEncryptedMessageInput,
        options: WaMessagePublishOptions | None = None,
    ) -> WaMessagePublishResult:
        """Build the encrypted envelope from ``message_input`` and publish it."""
        node = self.build_encrypted_message_node(message_input)
        return self.publish_node(node, options)

    def send_message_node(self, node: BinaryNode) -> None:
        """Fire-and-forget ``<message>`` send without awaiting an ack."""
        if node.tag != WA_MESSAGE_TAGS["MESSAGE"]:
            raise ValueError(f"invalid node tag for message send: {node.tag}")
        self._logger.debug(
            "message sent without waiting for ack",
            {
                "to": node.attrs.get("to"),
                "type": node.attrs.get("type"),
                "id": node.attrs.get("id"),
            },
        )
        self._send_node(node)

    def send_encrypted(self, message_input: WaEncryptedMessageInput) -> None:
        """Build an encrypted envelope and send it without awaiting an ack."""
        node = self.build_encrypted_message_node(message_input)
        self.send_message_node(node)

    def build_encrypted_message_node(
        self, message_input: WaEncryptedMessageInput
    ) -> BinaryNode:
        """Build the ``<message><enc/>`` envelope for ``publish_encrypted``."""
        attrs: dict[str, str] = {
            "to": message_input.to,
            "type": message_input.type if message_input.type is not None else "text",
        }
        if message_input.id:
            attrs["id"] = message_input.id
        if message_input.edit:
            attrs["edit"] = message_input.edit
        if message_input.category:
            attrs["category"] = message_input.category
        if message_input.push_priority:
            attrs["push_priority"] = message_input.push_priority
        if message_input.participant:
            attrs["participant"] = message_input.participant
        if message_input.addressing_mode:
            attrs["addressing_mode"] = message_input.addressing_mode
        if message_input.device_fanout:
            attrs["device_fanout"] = message_input.device_fanout
        enc_attrs: dict[str, str] = {
            "v": WA_MESSAGE_TYPES["ENC_VERSION"],
            "type": message_input.enc_type,
        }
        if message_input.mediatype:
            enc_attrs["mediatype"] = message_input.mediatype
        if message_input.enc_count is not None and message_input.enc_count > 0:
            enc_attrs["count"] = str(int(message_input.enc_count))
        children: list[BinaryNode] = [
            BinaryNode(
                tag=WA_MESSAGE_TAGS["ENC"],
                attrs=enc_attrs,
                content=message_input.ciphertext,
            )
        ]
        if message_input.device_identity:
            children.append(
                BinaryNode(
                    tag="device-identity",
                    attrs={},
                    content=message_input.device_identity,
                )
            )
        if message_input.meta_node is not None:
            children.append(message_input.meta_node)
        if message_input.privacy_token_node is not None:
            children.append(message_input.privacy_token_node)
        return BinaryNode(tag=WA_MESSAGE_TAGS["MESSAGE"], attrs=attrs, content=children)

    def send_receipt(self, receipt_input: WaSendReceiptInput) -> None:
        """Build and send a ``<receipt>`` stanza (delivery/read/played/etc.)."""
        node = _build_outbound_receipt_node(
            id=receipt_input.id,
            to=receipt_input.to,
            type=receipt_input.type
            if receipt_input.type is not None
            else WA_MESSAGE_TYPES["RECEIPT_TYPE_READ"],
            participant=receipt_input.participant,
            recipient=receipt_input.recipient,
            category=receipt_input.category,
            from_jid=receipt_input.from_jid,
            t=receipt_input.t,
            peer_participant_pn=receipt_input.peer_participant_pn,
            list_ids=receipt_input.list_ids,
            content=receipt_input.content,
        )
        self._logger.debug(
            "sending receipt node",
            {
                "to": node.attrs.get("to"),
                "id": node.attrs.get("id"),
                "type": node.attrs.get("type"),
            },
        )
        self._send_node(node)

    def _is_retryable_publish_error(self, error: Exception) -> bool:
        message = error.args[0] if error.args else str(error)
        return WA_RETRYABLE_PUBLISH_ERROR_RE.search(message) is not None

    def _extract_ack_metadata(self, ack_node: BinaryNode) -> WaMessageAckMetadata:
        addressing_mode_raw = ack_node.attrs.get("addressing_mode")
        addressing_mode = (
            addressing_mode_raw
            if addressing_mode_raw
            in (WA_ADDRESSING_MODES["PN"], WA_ADDRESSING_MODES["LID"])
            else None
        )
        return WaMessageAckMetadata(
            t=ack_node.attrs.get("t"),
            sync=ack_node.attrs.get("sync"),
            phash=ack_node.attrs.get("phash"),
            refresh_lid=ack_node.attrs.get("refresh_lid") == "true",
            addressing_mode=addressing_mode,
            count=parse_optional_int(ack_node.attrs.get("count")),
            error=parse_optional_int(ack_node.attrs.get("error")),
        )


__all__ = [
    "MessagePublishNackError",
    "QueryNodeFn",
    "SendNodeFn",
    "WaEncryptedMessageInput",
    "WaMessageAckMetadata",
    "WaMessageClient",
    "WaMessagePublishOptions",
    "WaMessagePublishResult",
    "WaMessageUploadInfo",
    "WaSendReceiptInput",
    "describe_ack_node",
    "is_ack_or_receipt_node",
    "is_negative_ack_node",
    "is_retryable_negative_ack",
]
