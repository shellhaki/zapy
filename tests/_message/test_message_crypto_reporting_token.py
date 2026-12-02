"""Port of ``src/message/crypto/__tests__/reporting-token.test.ts``."""

from __future__ import annotations

import secrets

from zapy._message.crypto.reporting_token import (
    BuildReportingTokenArtifactsResult,
    build_reporting_token_artifacts,
)
from zapy._proto import WAProto_pb2
from zapy._util.bytes import bytes_to_hex


def _reporting_message() -> WAProto_pb2.Message:
    return WAProto_pb2.Message(
        extendedTextMessage=WAProto_pb2.Message.ExtendedTextMessage(
            text="mensagem de teste com reporting token",
            contextInfo=WAProto_pb2.ContextInfo(
                mentionedJid=["5511999998888@s.whatsapp.net"]
            ),
        ),
        messageContextInfo=WAProto_pb2.MessageContextInfo(
            messageSecret=bytes([7]) * 32
        ),
    )


_STANZA_ID = "3EB0AABBCCDD"
_SENDER_USER_JID = "5511888887777@s.whatsapp.net"
_REMOTE_JID = "5511999998888@s.whatsapp.net"


def _build(
    message: WAProto_pb2.Message, message_bytes: bytes | None = None
) -> BuildReportingTokenArtifactsResult | None:
    if message_bytes is None:
        return build_reporting_token_artifacts(
            message=message,
            stanza_id=_STANZA_ID,
            sender_user_jid=_SENDER_USER_JID,
            remote_jid=_REMOTE_JID,
        )
    return build_reporting_token_artifacts(
        message=message,
        stanza_id=_STANZA_ID,
        sender_user_jid=_SENDER_USER_JID,
        remote_jid=_REMOTE_JID,
        message_bytes=message_bytes,
    )


def _pad_random_max16(message: bytes) -> bytes:
    """Append a random 1..16-byte PKCS#7-style pad (mirrors the TS helper)."""
    pad_length = secrets.randbelow(16) + 1
    return message + bytes([pad_length]) * pad_length


def _unpad_pkcs7(padded: bytes) -> bytes:
    if not padded:
        raise ValueError("unpad_pkcs7 given empty bytes")
    pad_length = padded[-1]
    if pad_length > len(padded):
        raise ValueError(
            f"unpad_pkcs7 given {len(padded)} bytes, but pad is {pad_length}"
        )
    return padded[:-pad_length] if pad_length else padded


def test_reporting_token_from_caller_bytes_matches_self_encoded_path() -> None:
    message = _reporting_message()
    from_message = _build(message)
    assert from_message is not None

    message_bytes = message.SerializeToString()
    from_bytes = _build(message, message_bytes)
    assert from_bytes is not None

    assert bytes_to_hex(from_bytes.reporting_token) == bytes_to_hex(
        from_message.reporting_token
    )
    assert bytes_to_hex(from_bytes.reporting_token_content) == bytes_to_hex(
        from_message.reporting_token_content
    )
    assert from_bytes.version == from_message.version


def test_unpadded_envelope_plaintext_matches_fresh_encode() -> None:
    message = _reporting_message()
    padded = _pad_random_max16(message.SerializeToString())
    from_envelope = _build(message, _unpad_pkcs7(padded))
    from_message = _build(message)
    assert from_envelope is not None
    assert from_message is not None
    assert bytes_to_hex(from_envelope.reporting_token) == bytes_to_hex(
        from_message.reporting_token
    )


def test_reporting_token_node_shape() -> None:
    artifacts = _build(_reporting_message())
    assert artifacts is not None
    assert artifacts.version == 2
    assert len(artifacts.reporting_token) == 16
    assert len(artifacts.reporting_token_key) == 32
    assert artifacts.node.tag == "reporting"
    assert isinstance(artifacts.node.content, list)
    assert len(artifacts.node.content) == 1
    child = artifacts.node.content[0]
    assert child.tag == "reporting_token"
    assert child.attrs == {"v": "2"}
    assert child.content == artifacts.reporting_token


def test_reporting_token_rejects_incompatible_messages() -> None:
    reaction = WAProto_pb2.Message(
        reactionMessage=WAProto_pb2.Message.ReactionMessage(text="👍"),
        messageContextInfo=WAProto_pb2.MessageContextInfo(
            messageSecret=bytes([7]) * 32
        ),
    )
    assert _build(reaction) is None

    vote = WAProto_pb2.Message(
        pollUpdateMessage=WAProto_pb2.Message.PollUpdateMessage(),
        messageContextInfo=WAProto_pb2.MessageContextInfo(
            messageSecret=bytes([7]) * 32
        ),
    )
    assert _build(vote) is None


def test_reporting_token_requires_secret_and_stanza_id() -> None:
    no_secret = WAProto_pb2.Message(
        extendedTextMessage=WAProto_pb2.Message.ExtendedTextMessage(text="hi")
    )
    assert _build(no_secret) is None

    empty_secret = _reporting_message()
    empty_secret.messageContextInfo.messageSecret = b""
    assert _build(empty_secret) is None

    assert (
        build_reporting_token_artifacts(
            message=_reporting_message(),
            stanza_id="   ",
            sender_user_jid=_SENDER_USER_JID,
            remote_jid=_REMOTE_JID,
        )
        is None
    )
