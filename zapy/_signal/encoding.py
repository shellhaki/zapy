"""Signal store helpers: addresses and ``COUNT(*)`` rows.

Mirrors ``src/signal/encoding.ts``. The coercion helpers below are local
mirrors of ``asNumber`` / ``asBytes`` / ``toBoolOrUndef`` from
``src/util/coercion.ts`` with the IDENTICAL error messages; they live here
(rather than ``zapy._util.coercion``) because that module does not expose
them yet. Keep the messages in sync if they are ever unified.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from zapy._protocol.defaults import HOST_DOMAIN
from zapy._signal.types import SignalAddress

_MAX_SAFE_INTEGER = 2**53 - 1


def _as_number(value: object, field: str) -> int:
    """Coerce to a safe integer or throw ``ValueError`` like TS ``asNumber``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"invalid number value for {field}")
    if (
        not math.isfinite(value)
        or int(value) != value
        or abs(value) > _MAX_SAFE_INTEGER
    ):
        raise ValueError(f"invalid {field}: {value}")
    return int(value)


def _as_bytes(value: object, field: str) -> bytes:
    """Coerce bytes-like to ``bytes`` or throw like TS ``asBytes``."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise ValueError(f"invalid bytes value for {field}")


def _to_bool_or_undef(value: object) -> bool | None:
    """``None`` stays ``None``; anything else becomes ``bool(value)``."""
    return None if value is None else bool(value)


@dataclass(frozen=True, slots=True)
class SignalAddressParts:
    """A flattened signal address with the server default applied."""

    user: str
    server: str
    device: int


# A single-row SQL result (mirrors ``StoreCountRow``).
StoreCountRow = Mapping[str, Any]


def to_signal_address_parts(address: SignalAddress) -> SignalAddressParts:
    """Flatten ``address``, defaulting a missing server to the host domain."""
    return SignalAddressParts(
        user=address.user,
        server=address.server if address.server is not None else HOST_DOMAIN,
        device=address.device,
    )


def decode_store_count(row: StoreCountRow | None, field: str) -> int:
    """Read the ``count`` field of a ``COUNT(*)`` row; missing row means ``0``."""
    if row is None:
        return 0
    try:
        value = row["count"]
    except (KeyError, IndexError):
        value = None
    return _as_number(value, field)
