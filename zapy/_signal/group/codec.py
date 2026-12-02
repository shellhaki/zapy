"""Sender-key wire codecs (mirrors ``src/signal/group/SenderKeyCodec.ts``)."""

from __future__ import annotations

from dataclasses import dataclass

from zapy._crypto.core.keys import read_versioned_content, to_serialized_pub_key
from zapy._proto import WAProto_pb2
from zapy._signal.group import SIGNAL_GROUP_VERSION
from zapy._util.bytes import assert_byte_length

_SIGNAL_SIGNATURE_LENGTH = 64


@dataclass(frozen=True, slots=True)
class ParsedDistributionPayload:
    """Decoded sender-key distribution message."""

    key_id: int
    iteration: int
    chain_key: bytes
    signing_public_key: bytes


@dataclass(frozen=True, slots=True)
class ParsedSenderKeyMessage:
    """Decoded sender-key message plus its versioned wire bytes."""

    key_id: int
    iteration: int
    ciphertext: bytes
    version_content_mac: bytes


def parse_distribution_payload(
    payload: bytes | bytearray,
) -> ParsedDistributionPayload:
    """Parse a versioned ``SenderKeyDistributionMessage`` payload."""
    body = read_versioned_content(bytes(payload), SIGNAL_GROUP_VERSION, 0)
    decoded = WAProto_pb2.SenderKeyDistributionMessage.FromString(body)
    if (
        not decoded.HasField("id")
        or not decoded.HasField("iteration")
        or not decoded.HasField("chainKey")
        or not decoded.HasField("signingKey")
    ):
        raise ValueError("invalid sender key distribution message")

    assert_byte_length(
        decoded.chainKey, 32, "sender key distribution chainKey must be 32 bytes"
    )
    return ParsedDistributionPayload(
        key_id=decoded.id,
        iteration=decoded.iteration,
        chain_key=bytes(decoded.chainKey),
        signing_public_key=to_serialized_pub_key(bytes(decoded.signingKey)),
    )


def parse_sender_key_message(
    version_content_mac: bytes | bytearray,
) -> ParsedSenderKeyMessage:
    """Parse a versioned ``SenderKeyMessage`` plus its trailing signature."""
    raw = bytes(version_content_mac)
    body = read_versioned_content(raw, SIGNAL_GROUP_VERSION, _SIGNAL_SIGNATURE_LENGTH)
    decoded = WAProto_pb2.SenderKeyMessage.FromString(body)
    if (
        not decoded.HasField("id")
        or not decoded.HasField("iteration")
        or not decoded.HasField("ciphertext")
    ):
        raise ValueError("invalid sender key message")
    return ParsedSenderKeyMessage(
        key_id=decoded.id,
        iteration=decoded.iteration,
        ciphertext=bytes(decoded.ciphertext),
        version_content_mac=raw,
    )
