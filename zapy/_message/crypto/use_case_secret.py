"""Per-use-case secret derivation (mirrors ``message/crypto/use-case-secret``)."""

from __future__ import annotations

from types import MappingProxyType
from typing import Mapping

from zapy._crypto import hkdf, random_bytes
from zapy._proto import WAProto_pb2

WA_MESSAGE_SECRET_BYTES = 32

WA_USE_CASE_SECRET_MODIFICATION_TYPES: Mapping[str, str] = MappingProxyType(
    {
        "POLL_VOTE": "Poll Vote",
        "ENC_REACTION": "Enc Reaction",
        "ENC_COMMENT": "Enc Comment",
        "REPORT_TOKEN": "Report Token",
        "EVENT_RESPONSE": "Event Response",
        "EVENT_EDIT_ENCRYPTED": "Event Edit",
        "MESSAGE_EDIT": "Message Edit",
        "POLL_EDIT_ENCRYPTED": "Poll Edit",
        "POLL_ADD_OPTION": "Poll Add Option",
    }
)

ModificationType = str

BytesLike = bytes | bytearray | memoryview


def _as_bytes(value: BytesLike) -> bytes:
    """Copy-free view of ``value`` as immutable ``bytes``."""
    if isinstance(value, bytes):
        return value
    return bytes(value)


def assert_message_secret(
    message_secret: BytesLike, context: str = "message secret"
) -> bytes:
    """Validate that ``message_secret`` is exactly 32 bytes and return it.

    Raises:
        ValueError: When the secret is not ``WA_MESSAGE_SECRET_BYTES`` long.
    """
    secret = _as_bytes(message_secret)
    if len(secret) != WA_MESSAGE_SECRET_BYTES:
        raise ValueError(
            f"{context} must be {WA_MESSAGE_SECRET_BYTES} bytes (got {len(secret)})"
        )
    return secret


def ensure_message_secret(message: WAProto_pb2.Message) -> WAProto_pb2.Message:
    """Return ``message`` with a ``messageContextInfo.messageSecret`` attached.

    When a non-empty secret is already present the message is returned
    unchanged; otherwise a fresh 32-byte secret is generated and attached to a
    copy.

    # DEVIATION: the TS ``randomBytesAsync`` is async only to push Node crypto
    onto the thread pool. ``zapy`` randomness is synchronous (``secrets`` is
    fast), so this function is synchronous too.
    """
    context_info = message.messageContextInfo
    if (
        message.HasField("messageContextInfo")
        and context_info.HasField("messageSecret")
        and len(context_info.messageSecret) > 0
    ):
        return message
    out = WAProto_pb2.Message()
    out.CopyFrom(message)
    out.messageContextInfo.messageSecret = random_bytes(WA_MESSAGE_SECRET_BYTES)
    return out


def create_use_case_secret(
    *,
    message_secret: BytesLike,
    stanza_id: str,
    parent_msg_original_sender: str,
    modification_sender: str,
    modification_type: ModificationType,
) -> bytes:
    """Derive the per-use-case secret for one addon modification.

    The HKDF info string is the canonical ``stanzaId + parentSender +
    modificationSender + modificationType`` concatenation, matching the TS
    implementation byte-for-byte.

    Raises:
        ValueError: When any JID/id input is empty or the secret is not 32 bytes.

    # DEVIATION: synchronous (see :func:`ensure_message_secret`); the TS
    version is ``async`` only because its ``hkdf`` helper is.
    """
    if not stanza_id.strip():
        raise ValueError("stanza id must be a non-empty string")
    if not parent_msg_original_sender.strip():
        raise ValueError("parent message original sender must be a non-empty string")
    if not modification_sender.strip():
        raise ValueError("modification sender must be a non-empty string")
    secret_info = (
        stanza_id + parent_msg_original_sender + modification_sender + modification_type
    ).encode("utf-8")
    return hkdf(
        assert_message_secret(message_secret),
        None,
        secret_info,
        WA_MESSAGE_SECRET_BYTES,
    )
