"""AES-GCM 12-byte nonce counter writer.

# DEVIATION: the TS version coerces ``counter`` with ``>>>`` (so negatives
wrap and floats truncate). Python requires a plain ``int`` in uint32 range
and raises ``ValueError`` otherwise; protocol callers always pass counters.
"""

from __future__ import annotations


def write_nonce_counter(out: bytearray, counter: int) -> None:
    """Write a 32-bit big-endian ``counter`` into the last 4 bytes of a 12-byte nonce.

    The first 8 bytes are left untouched.
    """
    if len(out) < 12:
        raise ValueError(f"nonce buffer must be at least 12 bytes, got {len(out)}")
    if isinstance(counter, bool) or not isinstance(counter, int):
        raise ValueError(f"nonce counter must be an integer, got {counter!r}")
    if counter < 0 or counter > 0xFFFFFFFF:
        raise ValueError("nonce counter overflow: exceeds uint32 range")
    out[8] = (counter >> 24) & 0xFF
    out[9] = (counter >> 16) & 0xFF
    out[10] = (counter >> 8) & 0xFF
    out[11] = counter & 0xFF
