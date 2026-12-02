"""Synchronous cryptographic randomness.

# DEVIATION: the TS ``random*Async`` functions are async only to push Node
crypto onto the thread pool. Per the porting rules they are synchronous here
(``secrets`` is fast), with the ``_async`` suffix dropped from the names.
"""

from __future__ import annotations

import secrets


def random_fill(
    target: bytearray, offset: int = 0, size: int | None = None
) -> bytearray:
    """Fill ``target[offset:offset+size]`` (default: to the end) with random bytes.

    Returns the same buffer for chaining.
    """
    end = len(target) if size is None else offset + size
    target[offset:end] = secrets.token_bytes(end - offset)
    return target


def random_int(min_value: int, max_value: int) -> int:
    """A random integer in ``[min_value, max_value)``."""
    return secrets.randbelow(max_value - min_value) + min_value


def random_bytes(size: int) -> bytes:
    """``size`` cryptographically secure random bytes."""
    return secrets.token_bytes(size)
