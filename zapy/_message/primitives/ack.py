"""Ack/receipt classification (mirrors ``src/message/primitives/ack.ts``).

The message-layer ``<ack>`` / ``<receipt>`` builders mirror the ``message``,
``delivery``, ``retry`` and ``server_error`` branches of ``buildAckNode`` /
``buildReceiptNode`` in ``src/transport/node/builders/global.ts``; they travel
with the consumer layer (see ``PORTING_STATUS.md``) until the transport layer
ports them.

TEMPORARY (sibling layers not yet ported): the ``WA_*`` tables below are
verbatim copies of ``src/protocol/message.ts`` and the JID helpers are
verbatim ports of the used parts of ``src/protocol/jid.ts``. They move to
their canonical modules (``zapy._protocol.*``) once those land; the call sites
already match the canonical shapes.
"""

from __future__ import annotations

from zapy._transport.types import BinaryNode

# Verbatim ``src/protocol/message.ts``.
WA_MESSAGE_TAGS: dict[str, str] = {
    "MESSAGE": "message",
    "ENC": "enc",
    "RECEIPT": "receipt",
    "ACK": "ack",
    "ERROR": "error",
}

# Verbatim ``src/protocol/message.ts``.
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

# Verbatim ``src/protocol/message.ts``.
WA_RETRYABLE_ACK_CODES: tuple[str, ...] = ("408", "429", "500", "503")

# Verbatim ``src/protocol/defaults.ts`` server names used by the JID helpers.
_GROUP_SERVER = "g.us"
_BROADCAST_SERVER = "broadcast"


def _is_group_or_broadcast_jid(jid: str) -> bool:
    return jid.endswith(f"@{_GROUP_SERVER}") or jid.endswith(f"@{_BROADCAST_SERVER}")


def is_ack_or_receipt_node(node: BinaryNode) -> bool:
    """Whether the stanza is an ``<ack>`` or a ``<receipt>``."""
    return node.tag == WA_MESSAGE_TAGS["ACK"] or node.tag == WA_MESSAGE_TAGS["RECEIPT"]


def is_negative_ack_node(node: BinaryNode) -> bool:
    """Whether the stanza nacks.

    True for ``<error>``, an ``ack`` carrying ``error``, or error type/class.
    """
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
    """Whether a nack carries a retryable code (408/429/500/503) or retry type."""
    code = node.attrs.get("code")
    if code and code in WA_RETRYABLE_ACK_CODES:
        return True
    ack_type = node.attrs.get("type")
    if ack_type and (
        ack_type == "wait" or ack_type == "retry" or ack_type == "timeout"
    ):
        return True
    return False


def describe_ack_node(node: BinaryNode) -> str:
    """One-line ``tag=… id=… type=… class=… code=… error=…`` summary for logs."""
    description = f"tag={node.tag}"
    for key in ("id", "type", "class", "code", "error"):
        value = node.attrs.get(key)
        if value:
            description += f" {key}={value}"
    return description


def build_message_ack_node(
    node: BinaryNode,
    *,
    id: str,
    to: str,
    from_: str | None = None,
    type_override: str | None = None,
    participant: str | None = None,
    recipient: str | None = None,
    error: int | str | None = None,
) -> BinaryNode:
    """Build ``<ack class=message …/>`` echoing a stanza (builder ``message``)."""
    attrs: dict[str, str] = {
        "id": id,
        "to": to,
        "class": WA_MESSAGE_TYPES["ACK_CLASS_MESSAGE"],
    }
    if error is not None:
        attrs["error"] = str(error)
    stanza_type = type_override if type_override is not None else node.attrs.get("type")
    if stanza_type:
        attrs["type"] = stanza_type
    resolved_participant = (
        participant if participant is not None else node.attrs.get("participant")
    )
    if resolved_participant:
        attrs["participant"] = resolved_participant
    if recipient:
        attrs["recipient"] = recipient
    if from_:
        attrs["from"] = from_
    return BinaryNode(tag=WA_MESSAGE_TAGS["ACK"], attrs=attrs)


def build_delivery_receipt_node(node: BinaryNode, *, id: str, to: str) -> BinaryNode:
    """Build the standard delivery ``<receipt>`` (builder ``delivery`` kind)."""
    attrs: dict[str, str] = {"id": id, "to": to}
    if node.attrs.get("participant") and _is_group_or_broadcast_jid(to):
        participant = node.attrs.get("participant")
        if participant:
            attrs["participant"] = participant
    if node.attrs.get("category") == "peer":
        attrs["type"] = WA_MESSAGE_TYPES["RECEIPT_TYPE_PEER"]
    return BinaryNode(tag=WA_MESSAGE_TAGS["RECEIPT"], attrs=attrs)


def build_retry_receipt_node(
    node: BinaryNode, *, id: str, to: str, retry_count: int | None = None
) -> BinaryNode:
    """Build ``<receipt type=retry>`` asking for a re-send (builder ``retry``)."""
    attrs: dict[str, str] = {
        "id": id,
        "to": to,
        "type": WA_MESSAGE_TYPES["RECEIPT_TYPE_RETRY"],
    }
    if node.attrs.get("category") == "peer":
        attrs["category"] = "peer"
    if node.attrs.get("recipient") and node.attrs.get("category") != "peer":
        recipient = node.attrs.get("recipient")
        if recipient:
            attrs["recipient"] = recipient
    if node.attrs.get("participant") and _is_group_or_broadcast_jid(to):
        participant = node.attrs.get("participant")
        if participant:
            attrs["participant"] = participant
    count = retry_count if retry_count is not None else 1
    if (
        not isinstance(count, int)
        or isinstance(count, bool)
        or count <= 0
        or count > 2**53 - 1
    ):
        count = 1
    retry_attrs: dict[str, str] = {"count": str(count), "id": id}
    timestamp = node.attrs.get("t")
    if timestamp:
        retry_attrs["t"] = timestamp
    return BinaryNode(
        tag=WA_MESSAGE_TAGS["RECEIPT"],
        attrs=attrs,
        content=[BinaryNode(tag="retry", attrs=retry_attrs)],
    )


def build_server_error_receipt_node(
    *,
    id: str,
    to: str,
    encrypt_ciphertext: bytes,
    encrypt_iv: bytes,
    rmr_jid: str | None = None,
    rmr_from_me: bool | str | None = None,
    rmr_participant: str | None = None,
) -> BinaryNode:
    """Build ``<receipt type=server-error>`` for a reupload request."""
    attrs: dict[str, str] = {
        "id": id,
        "to": to,
        "type": WA_MESSAGE_TYPES["RECEIPT_TYPE_SERVER_ERROR"],
    }
    content = [
        BinaryNode(
            tag="encrypt",
            attrs={},
            content=[
                BinaryNode(tag="enc_p", attrs={}, content=bytes(encrypt_ciphertext)),
                BinaryNode(tag="enc_iv", attrs={}, content=bytes(encrypt_iv)),
            ],
        )
    ]
    if rmr_jid is not None or rmr_from_me is not None or rmr_participant is not None:
        rmr_attrs: dict[str, str] = {}
        if rmr_jid is not None:
            rmr_attrs["jid"] = rmr_jid
        if rmr_from_me is not None:
            rmr_attrs["from_me"] = (
                str(rmr_from_me).lower()
                if isinstance(rmr_from_me, bool)
                else str(rmr_from_me)
            )
        if rmr_participant is not None:
            rmr_attrs["participant"] = rmr_participant
        content.append(BinaryNode(tag="rmr", attrs=rmr_attrs))
    return BinaryNode(tag=WA_MESSAGE_TAGS["RECEIPT"], attrs=attrs, content=content)
