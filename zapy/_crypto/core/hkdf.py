"""HKDF-SHA256 key derivation (manual extract-and-expand, RFC 5869)."""

from __future__ import annotations

import hashlib
import hmac

HashInput = (
    bytes | bytearray | list[bytes] | list[bytearray] | tuple[bytes | bytearray, ...]
)


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf(
    ikm: bytes | bytearray,
    salt: bytes | bytearray | None,
    info: bytes | bytearray,
    out_length: int,
) -> bytes:
    """Derive ``out_length`` bytes from ``ikm`` (empty salt when ``None``)."""
    prk = _hmac_sha256(bytes(salt) if salt is not None else b"", bytes(ikm))
    info_bytes = bytes(info)
    okm = b""
    block = b""
    counter = 1
    while len(okm) < out_length:
        block = _hmac_sha256(prk, block + info_bytes + bytes([counter]))
        okm += block
        counter += 1
    return okm[:out_length]


def hkdf_split(
    ikm: bytes | bytearray, salt: bytes | bytearray | None, info: bytes | bytearray
) -> tuple[bytes, bytes]:
    """Derive 64 bytes and return them split into two 32-byte halves."""
    out = hkdf(ikm, salt, info, 64)
    return out[:32], out[32:]
