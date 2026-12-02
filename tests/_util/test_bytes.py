"""Byte-helper tests for the functions the crypto layer relies on."""

from __future__ import annotations

import pytest

from zapy._util.bytes import (
    assert_byte_length,
    bytes_to_base64_urlsafe,
    bytes_to_hex,
    decode_base64_url,
    hex_to_bytes,
    int_to_bytes,
    uint8_equal,
    uint8_timing_safe_equal,
)


def test_hex_round_trip() -> None:
    assert bytes_to_hex(bytes([0, 1, 254, 255])) == "0001feff"
    assert hex_to_bytes("0001feff") == bytes([0, 1, 254, 255])
    with pytest.raises(ValueError, match="even length"):
        hex_to_bytes("abc")
    with pytest.raises(ValueError, match="invalid hex"):
        hex_to_bytes("zz")


def test_base64url_round_trip() -> None:
    raw = bytes([12]) * 32
    assert decode_base64_url(bytes_to_base64_urlsafe(raw), "field") == raw
    with pytest.raises(ValueError, match="missing field"):
        decode_base64_url("", "field")


def test_assert_byte_length() -> None:
    assert_byte_length(bytes(32), 32, "x must be 32 bytes")
    with pytest.raises(ValueError, match="must be 32 bytes"):
        assert_byte_length(bytes(31), 32, "x must be 32 bytes")


def test_int_to_bytes_is_big_endian() -> None:
    assert int_to_bytes(4, 0x01020304) == bytes([1, 2, 3, 4])
    assert int_to_bytes(1, 5) == bytes([5])
    assert int_to_bytes(3, 7) == bytes([0, 0, 7])
    with pytest.raises(ValueError, match="invalid integer value"):
        int_to_bytes(1, -1)


def test_equality_helpers() -> None:
    assert uint8_equal(b"ab", b"ab") is True
    assert uint8_equal(b"ab", b"ac") is False
    assert uint8_equal(b"a", b"ab") is False
    assert uint8_timing_safe_equal(b"ab", b"ab") is True
    assert uint8_timing_safe_equal(b"ab", b"ac") is False
    assert uint8_timing_safe_equal(b"a", b"ab") is False
