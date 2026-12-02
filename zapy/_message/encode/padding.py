"""Random padding helpers (mirrors ``src/message/encode/padding.ts``)."""

from __future__ import annotations

import os

# DEVIATION: the oracle batches randomness through an async pool
# (``randomBytesAsync``) to avoid per-message overhead; here ``os.urandom``
# is fast enough to draw synchronously, so the function is plain sync code.

_RANDOM_PAD_MAX_16_MASK = 0x0F


def write_random_pad_max16(message: bytes) -> bytes:
    """Append 1-16 PKCS#7-style random pad bytes to ``message``."""
    pad_length = (os.urandom(1)[0] & _RANDOM_PAD_MAX_16_MASK) + 1
    return bytes(message) + bytes((pad_length,)) * pad_length


def unpad_pkcs7(data: bytes) -> bytes:
    """Strip trailing PKCS#7-style padding, throwing on malformed input."""
    if len(data) == 0:
        raise ValueError("unpadPkcs7 given empty bytes")
    pad_length = data[-1]
    if pad_length > len(data):
        raise ValueError(f"unpadPkcs7 given {len(data)} bytes, but pad is {pad_length}")
    return data[: len(data) - pad_length]
