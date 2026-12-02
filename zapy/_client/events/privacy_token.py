"""Privacy-token notification parser (``src/client/events/privacy-token.ts``)."""

from __future__ import annotations

import math
from dataclasses import dataclass

from zapy._transport.node.helpers import find_node_child, get_node_children
from zapy._transport.types import BinaryNode

# Mirrors ``WA_PRIVACY_TOKEN_TAGS`` in ``src/protocol/privacy-token.ts``.
_TOKENS = "tokens"
_TOKEN = "token"

_MAX_SAFE_INTEGER = 2**53 - 1


def _to_number(text: str) -> float:
    try:
        return float(text.strip())
    except ValueError:
        return float("nan")


def _as_number(value: object, field: str) -> int:
    """Throw unless ``value`` is a safe integer (mirrors ``asNumber``)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"invalid number value for {field}")
    if (
        not math.isfinite(value)
        or int(value) != value
        or abs(value) > _MAX_SAFE_INTEGER
    ):
        raise ValueError(f"invalid number value for {field}")
    return int(value)


@dataclass(frozen=True, slots=True)
class ParsedPrivacyToken:
    """One ``<token>`` entry of a privacy-token notification."""

    type: str
    token_bytes: bytes
    timestamp_s: int


def parse_privacy_token_notification(node: BinaryNode) -> list[ParsedPrivacyToken]:
    """Parse the ``<tokens>`` block of a privacy-token notification."""
    tokens_node = find_node_child(node, _TOKENS)
    if tokens_node is None:
        return []
    result: list[ParsedPrivacyToken] = []
    for child in get_node_children(tokens_node):
        if child.tag != _TOKEN:
            continue
        token_type = child.attrs.get("type")
        if not token_type:
            continue
        raw_timestamp = child.attrs.get("t")
        if not raw_timestamp:
            continue
        content = child.content
        if not isinstance(content, (bytes, bytearray)):
            continue
        result.append(
            ParsedPrivacyToken(
                type=token_type,
                token_bytes=bytes(content),
                timestamp_s=_as_number(_to_number(raw_timestamp), "privacy_token.t"),
            )
        )
    return result
