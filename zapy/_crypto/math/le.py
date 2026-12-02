"""Little-endian byte/integer conversions (exact: Python ints are unbounded)."""

from __future__ import annotations


def bytes_to_big_int_le(data: bytes | bytearray) -> int:
    """Interpret little-endian bytes as an integer (truncating, like the TS loop)."""
    return int.from_bytes(bytes(data), "little")


def big_int_to_bytes_le(value: int, length: int) -> bytes:
    """Encode the low ``length`` bytes of ``value`` little-endian."""
    return (value & ((1 << (length * 8)) - 1)).to_bytes(length, "little")
