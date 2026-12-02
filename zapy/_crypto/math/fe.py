"""Field element arithmetic for GF(2**255-19).

Representation: 16 limbs of 16 bits in a plain list (tweetnacl style).
The TS source hand-unrolls multiply/square in float64; every intermediate
fits well under 2**53, so the unrolled code computes the exact integer
result. This port computes that same exact result directly with Python ints
(behavior, not the float optimization): all observable outputs (packed
bytes, chained operations) are identical, as the golden vectors prove.

Every op reads its inputs fully before writing ``out``, so aliased calls
such as ``fe_mul(a, a, b)`` are safe.
"""

from __future__ import annotations

from zapy._crypto.math.prime import FIELD_P
from zapy._crypto.math.types import Fe, new_fe

__all__ = [
    "fe",
    "fe_add",
    "fe_copy",
    "fe_from_big_int",
    "fe_from_bytes",
    "fe_inv",
    "fe_mul",
    "fe_neg",
    "fe_pack",
    "fe_sqr",
    "fe_sqr_n",
    "fe_to_big_int",
]

_MASK16 = 0xFFFF


def fe() -> Fe:
    """A zero field element."""
    return new_fe()


def fe_copy(out: Fe, a: Fe) -> None:
    out[:] = a


def fe_from_big_int(n: int) -> Fe:
    """Split into 16 little-endian 16-bit limbs (high bits truncated)."""
    out = new_fe()
    current = n
    for i in range(16):
        out[i] = current & _MASK16
        current >>= 16
    return out


def _limb_value(a: Fe) -> int:
    return sum(limb << (16 * i) for i, limb in enumerate(a))


def _to_limbs(value: int) -> Fe:
    return fe_from_big_int(value % FIELD_P)


def fe_to_big_int(a: Fe) -> int:
    """Pack limbs to 32 LE bytes, then read back (fully reduced, like ``fePack``)."""
    out = bytearray(32)
    fe_pack(out, a)
    return int.from_bytes(bytes(out), "little")


def fe_from_bytes(out: Fe, data: bytes | bytearray) -> None:
    """Load 16 limbs from 32 LE bytes, masking bit 255."""
    for i in range(16):
        out[i] = data[2 * i] | (data[2 * i + 1] << 8)
    out[15] &= 0x7FFF


def fe_pack(out: bytearray, n: Fe) -> None:
    """Reduce mod p and write 32 LE bytes. Reduces any limb magnitudes."""
    packed = (_limb_value(n) % FIELD_P).to_bytes(32, "little")
    out[0:32] = packed


def fe_add(out: Fe, a: Fe, b: Fe) -> None:
    result = _to_limbs(_limb_value(a) + _limb_value(b))
    out[:] = result


def fe_sub(out: Fe, a: Fe, b: Fe) -> None:
    result = _to_limbs(_limb_value(a) - _limb_value(b))
    out[:] = result


def fe_neg(out: Fe, a: Fe) -> None:
    result = _to_limbs(-_limb_value(a))
    out[:] = result


def fe_mul(out: Fe, a: Fe, b: Fe) -> None:
    result = _to_limbs(_limb_value(a) * _limb_value(b))
    out[:] = result


def fe_sqr(out: Fe, a: Fe) -> None:
    value = _limb_value(a)
    result = _to_limbs(value * value)
    out[:] = result


def fe_sqr_n(out: Fe, a: Fe, n: int) -> None:
    current = list(a)
    for _ in range(n):
        value = _limb_value(current)
        current = _to_limbs(value * value)
    out[:] = current


def fe_inv(out: Fe, a: Fe) -> None:
    result = _to_limbs(pow(_limb_value(a), FIELD_P - 2, FIELD_P))
    out[:] = result
