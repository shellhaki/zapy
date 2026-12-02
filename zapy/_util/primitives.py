"""Shared pure helpers (mirrors the used parts of ``src/util/primitives.ts``)."""

from __future__ import annotations

import math
import re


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


_DIGITS_ONLY_RE = re.compile(r"^[0-9]+$")


def parse_optional_int(value: str | None) -> int | None:
    """Parse an all-digit string to int; empty/missing/non-digit → None."""
    if not value:
        return None
    if not _DIGITS_ONLY_RE.match(value):
        return None
    parsed = int(value, 10)
    if abs(parsed) > 2**53 - 1:
        return None
    return parsed
