"""Wire parsing for Signal key bundles (mirrors ``src/signal/api/codec.ts``).

The shared key-bundle records (``SignalAddress``, ``SignalPreKeyBundle`` and
its parts) live here next to the bundle parser. In the oracle they belong to
``src/signal/types.ts``; they move to ``zapy._signal.types`` once the session
layer lands there.
"""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._signal.api.constants import (
    SIGNAL_KEY_DATA_LENGTH,
    SIGNAL_KEY_ID_LENGTH,
    SIGNAL_SIGNATURE_LENGTH,
)
from zapy._signal.types import (
    SignalPreKeyBundleOneTimeKey,
    SignalPreKeyBundleSignedKey,
)
from zapy._transport.node.helpers import (
    decode_node_content_base64_or_bytes,
    find_node_children_by_tags,
)
from zapy._transport.types import BinaryNode


@dataclass(frozen=True, slots=True)
class ParsedSignalKeyBundleNode:
    """``identity / skey / key / device-identity`` shape of a bundle node."""

    identity: bytes
    signed_key: SignalPreKeyBundleSignedKey
    one_time_key: SignalPreKeyBundleOneTimeKey | None = None
    device_identity: bytes | None = None


def decode_exact_length(
    value: bytes | str | list[BinaryNode] | None, field: str, expected_length: int
) -> bytes:
    """Decode binary node content, requiring exactly ``expected_length`` bytes."""
    raw = decode_node_content_base64_or_bytes(value, field)
    if len(raw) != expected_length:
        raise ValueError(f"{field} must be {expected_length} bytes")
    return raw


def parse_uint(value: bytes, field: str) -> int:
    """Big-endian unsigned integer of 1-4 bytes (mirrors the oracle shifts)."""
    if len(value) == 1:
        return value[0]
    if len(value) == 2:
        return (value[0] << 8) | value[1]
    if len(value) == 3:
        return (value[0] << 16) | (value[1] << 8) | value[2]
    if len(value) == 4:
        return int.from_bytes(value, "big")
    raise ValueError(f"{field} has invalid byte length")


def parse_signal_key_bundle_from_node(
    node: BinaryNode, field_prefix: str
) -> ParsedSignalKeyBundleNode:
    """Parse the ``identity / skey / key / device-identity`` bundle shape.

    The caller parses a sibling ``registration`` node separately; it lives at
    the same level for session/missing-prekey bundles and is omitted from
    retry bundles.
    """
    bundle_parts = find_node_children_by_tags(
        node,
        [
            WA_NODE_TAGS["IDENTITY"],
            WA_NODE_TAGS["SKEY"],
            WA_NODE_TAGS["KEY"],
            WA_NODE_TAGS["DEVICE_IDENTITY"],
        ],
    )
    identity_node = bundle_parts[0]
    signed_key_node = bundle_parts[1]
    one_time_key_node = bundle_parts[2]
    device_identity_node = bundle_parts[3]
    if identity_node is None:
        raise ValueError(f"{field_prefix} missing identity node")
    if signed_key_node is None:
        raise ValueError(f"{field_prefix} missing signed pre-key node")

    identity = decode_exact_length(
        identity_node.content, f"{field_prefix}.identity", SIGNAL_KEY_DATA_LENGTH
    )

    signed_parts = find_node_children_by_tags(
        signed_key_node,
        [WA_NODE_TAGS["ID"], WA_NODE_TAGS["VALUE"], WA_NODE_TAGS["SIGNATURE"]],
    )
    signed_id_node = signed_parts[0]
    signed_value_node = signed_parts[1]
    signed_signature_node = signed_parts[2]
    if (
        signed_id_node is None
        or signed_value_node is None
        or signed_signature_node is None
    ):
        raise ValueError(f"{field_prefix} signed pre-key is incomplete")
    signed_key = SignalPreKeyBundleSignedKey(
        id=parse_uint(
            decode_exact_length(
                signed_id_node.content,
                f"{field_prefix}.skey.id",
                SIGNAL_KEY_ID_LENGTH,
            ),
            f"{field_prefix}.skey.id",
        ),
        public_key=decode_exact_length(
            signed_value_node.content,
            f"{field_prefix}.skey.value",
            SIGNAL_KEY_DATA_LENGTH,
        ),
        signature=decode_exact_length(
            signed_signature_node.content,
            f"{field_prefix}.skey.signature",
            SIGNAL_SIGNATURE_LENGTH,
        ),
    )

    one_time_key: SignalPreKeyBundleOneTimeKey | None = None
    if one_time_key_node is not None:
        one_time_parts = find_node_children_by_tags(
            one_time_key_node, [WA_NODE_TAGS["ID"], WA_NODE_TAGS["VALUE"]]
        )
        one_time_id_node = one_time_parts[0]
        one_time_value_node = one_time_parts[1]
        if one_time_id_node is None or one_time_value_node is None:
            raise ValueError(f"{field_prefix} one-time pre-key is incomplete")
        one_time_key = SignalPreKeyBundleOneTimeKey(
            id=parse_uint(
                decode_exact_length(
                    one_time_id_node.content,
                    f"{field_prefix}.key.id",
                    SIGNAL_KEY_ID_LENGTH,
                ),
                f"{field_prefix}.key.id",
            ),
            public_key=decode_exact_length(
                one_time_value_node.content,
                f"{field_prefix}.key.value",
                SIGNAL_KEY_DATA_LENGTH,
            ),
        )

    device_identity: bytes | None = None
    if device_identity_node is not None:
        device_identity = decode_node_content_base64_or_bytes(
            device_identity_node.content, f"{field_prefix}.device-identity"
        )

    return ParsedSignalKeyBundleNode(
        identity=identity,
        signed_key=signed_key,
        one_time_key=one_time_key,
        device_identity=device_identity,
    )
