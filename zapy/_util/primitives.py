"""Shared pure helpers (mirrors the used parts of ``src/util/primitives.ts``)."""

from __future__ import annotations

import math


def to_error(value: object) -> Exception:
    """Normalize an unknown throw value to an ``Exception``."""
    if isinstance(value, Exception):
        return value
    if isinstance(value, str):
        return ValueError(value)
    if isinstance(value, (int, float, bool)):
        return ValueError(str(value))
    if isinstance(value, dict):
        message = value.get("message")
        if isinstance(message, str) and message:
            return ValueError(message)
    if value is not None and not isinstance(value, (str, int, float, bool, dict)):
        message = getattr(value, "message", None)
        if isinstance(message, str) and message:
            return ValueError(message)
    return ValueError(f"Unknown error: {value!r}")


def normalize_non_negative_integer(value: object, fallback: int) -> int:
    """Truncate numbers toward zero and clamp at zero; anything else → fallback."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return fallback
    if not math.isfinite(value):
        return fallback
    return max(0, math.trunc(value))
