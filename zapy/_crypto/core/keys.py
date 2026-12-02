"""Signal-style public key serialization and versioned envelopes."""

from __future__ import annotations

from zapy._util.bytes import assert_byte_length

_SERIALIZED_PUB_KEY_PREFIX = 5


def to_serialized_pub_key(key: bytes | bytearray) -> bytes:
    """32-byte raw key to 33-byte prefixed form; valid 33-byte input passes through."""
    raw = bytes(key)
    if len(raw) == 33:
        if raw[0] != _SERIALIZED_PUB_KEY_PREFIX:
            raise ValueError("invalid serialized signal public key prefix")
        return raw
    assert_byte_length(raw, 32, f"invalid signal public key length {len(raw)}")
    return bytes([_SERIALIZED_PUB_KEY_PREFIX]) + raw


def to_raw_pub_key(key: bytes | bytearray) -> bytes:
    """33-byte serialized key to 32-byte raw form; 32-byte input passes through."""
    raw = bytes(key)
    if len(raw) == 32:
        return raw
    if len(raw) == 33 and raw[0] == _SERIALIZED_PUB_KEY_PREFIX:
        return raw[1:]
    raise ValueError(f"invalid signal public key length {len(raw)}")


def prepend_version(content: bytes | bytearray, version: int) -> bytes:
    """Prepend a ``(version << 4) | version`` byte to ``content``."""
    return bytes([(version << 4 | version) & 0xFF]) + bytes(content)


def read_versioned_content(
    version_content: bytes | bytearray, expected_version: int, suffix_length: int
) -> bytes:
    """Validate the version nibble and return the body without the trailing suffix."""
    raw = bytes(version_content)
    if len(raw) < 1:
        raise ValueError("signal versioned content is empty")
    version = raw[0] >> 4
    if version != expected_version:
        if version < expected_version:
            raise ValueError("legacy signal version")
        raise ValueError(f"unsupported signal version {version}")
    body_end = len(raw) - suffix_length
    if body_end <= 1:
        raise ValueError("invalid signal content length")
    return raw[1:body_end]
