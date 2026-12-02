"""Small value helpers (mirrors the used parts of ``src/util/coercion.ts``)."""

from __future__ import annotations

import math

_MAX_SAFE_INTEGER = 2**53 - 1


def resolve_optional_positive(value: int | float | None, name: str) -> int | None:
    """Return ``value`` when a positive safe int, else throw (``None`` passes)."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive safe integer")
    if (
        not math.isfinite(value)
        or int(value) != value
        or abs(value) > _MAX_SAFE_INTEGER
        or value <= 0
    ):
        raise ValueError(f"{name} must be a positive safe integer")
    return int(value)


def resolve_positive(value: int | float | None, fallback: int, name: str) -> int:
    """``resolve_optional_positive`` with a fallback for ``None``."""
    resolved = resolve_optional_positive(value, name)
    return fallback if resolved is None else resolved
