"""Byte helpers shared across ``zapy`` internals.

Mirrors the ``src/util/bytes.ts`` functions that the crypto layer needs.
``bytes`` is the only binary type: helpers accept ``bytes`` (or
``bytearray`` where the caller mutates) and always return ``bytes``.
"""

from __future__ import annotations

import base64
import binascii
import hmac
from collections.abc import Sequence

EMPTY_BYTES: bytes = b""


def bytes_to_hex(value: bytes | bytearray) -> str:
    """Encode binary data as lowercase hex."""
    return bytes(value).hex()


def hex_to_bytes(value: str) -> bytes:
    """Decode a hex string. Throws on odd length or non-hex characters."""
    if len(value) & 1:
        raise ValueError("hex string must have even length")
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise ValueError("invalid hex character") from None


def bytes_to_base64_urlsafe(value: bytes | bytearray) -> str:
    """Encode as base64url without padding."""
    return base64.urlsafe_b64encode(bytes(value)).rstrip(b"=").decode("ascii")


def decode_base64_url(value: str | None, field: str) -> bytes:
    """Decode base64url (padding restored). Throws on empty input."""
    if not value:
        raise ValueError(f"missing {field}")
    padded = value.replace("-", "+").replace("_", "/")
    padded += "=" * (-len(padded) % 4)
    try:
        return base64.b64decode(padded, validate=True)
    except binascii.Error:
        raise ValueError(f"invalid base64 payload for {field}") from None


def assert_byte_length(value: bytes | bytearray, expected: int, message: str) -> None:
    """Throw ``ValueError(message)`` unless ``value`` is exactly ``expected`` bytes."""
    if len(value) != expected:
        raise ValueError(message)


def concat_bytes(parts: Sequence[bytes | bytearray]) -> bytes:
    """Concatenate chunks into one new ``bytes`` object."""
    return b"".join(bytes(part) for part in parts)


def int_to_bytes(byte_length: int, value: int) -> bytes:
    """Encode a non-negative safe integer big-endian."""
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 0
        or value > 2**53 - 1
    ):
        raise ValueError(f"invalid integer value: {value}")
    return bytes((value >> (8 * i)) & 0xFF for i in reversed(range(byte_length)))


def uint8_timing_safe_equal(left: bytes | bytearray, right: bytes | bytearray) -> bool:
    """Constant-time equality for MAC/HMAC/signature comparison."""
    return hmac.compare_digest(bytes(left), bytes(right))


def uint8_equal(left: bytes | bytearray, right: bytes | bytearray) -> bool:
    """XOR-accumulated equality for non-secret data."""
    if len(left) != len(right):
        return False
    diff = 0
    for a, b in zip(left, right):
        diff |= a ^ b
    return diff == 0
