"""Twisted-Edwards point arithmetic and scalar multiplication.

Pure functions over fresh points (the TS source reuses module scratch
buffers as a single-threaded optimization; behavior is identical).
"""

from __future__ import annotations

from zapy._crypto.math.constants import BASE_POINT, FE_TWO_D, IDENTITY_POINT
from zapy._crypto.math.fe import (
    fe_add,
    fe_copy,
    fe_inv,
    fe_mul,
    fe_neg,
    fe_pack,
    fe_sub,
)
from zapy._crypto.math.mod import mod_group
from zapy._crypto.math.types import ExtendedPoint, Fe, new_fe

_W = 5
_HALF_W = 1 << _W
_MASK = _HALF_W - 1


def _new_point() -> ExtendedPoint:
    return ExtendedPoint(x=new_fe(), y=new_fe(), z=new_fe(), t=new_fe())


def _clone_point(p: ExtendedPoint) -> ExtendedPoint:
    out = _new_point()
    fe_copy(out.x, p.x)
    fe_copy(out.y, p.y)
    fe_copy(out.z, p.z)
    fe_copy(out.t, p.t)
    return out


def _add_points(a: ExtendedPoint, b: ExtendedPoint) -> ExtendedPoint:
    out = _new_point()
    a_term: Fe = new_fe()
    b_term: Fe = new_fe()
    c_term: Fe = new_fe()
    d_term: Fe = new_fe()
    e_term: Fe = new_fe()
    f_term: Fe = new_fe()
    g_term: Fe = new_fe()
    h_term: Fe = new_fe()
    tmp: Fe = new_fe()

    fe_sub(tmp, a.y, a.x)
    fe_sub(a_term, b.y, b.x)
    fe_mul(a_term, tmp, a_term)

    fe_add(tmp, a.y, a.x)
    fe_add(b_term, b.y, b.x)
    fe_mul(b_term, tmp, b_term)

    fe_mul(c_term, FE_TWO_D, a.t)
    fe_mul(c_term, c_term, b.t)

    fe_add(d_term, a.z, a.z)
    fe_mul(d_term, d_term, b.z)

    fe_sub(e_term, b_term, a_term)
    fe_sub(f_term, d_term, c_term)
    fe_add(g_term, d_term, c_term)
    fe_add(h_term, b_term, a_term)

    fe_mul(out.x, e_term, f_term)
    fe_mul(out.y, g_term, h_term)
    fe_mul(out.z, f_term, g_term)
    fe_mul(out.t, e_term, h_term)
    return out


def _double_point(point: ExtendedPoint) -> ExtendedPoint:
    out = _new_point()
    a_term: Fe = new_fe()
    b_term: Fe = new_fe()
    c_term: Fe = new_fe()
    d_term: Fe = new_fe()
    e_term: Fe = new_fe()
    f_term: Fe = new_fe()
    g_term: Fe = new_fe()
    h_term: Fe = new_fe()
    tmp: Fe = new_fe()

    fe_mul(a_term, point.x, point.x)
    fe_mul(b_term, point.y, point.y)
    fe_mul(c_term, point.z, point.z)
    fe_add(c_term, c_term, c_term)
    fe_neg(d_term, a_term)

    fe_add(tmp, point.x, point.y)
    fe_mul(e_term, tmp, tmp)
    fe_add(tmp, a_term, b_term)
    fe_sub(e_term, e_term, tmp)

    fe_add(g_term, d_term, b_term)
    fe_sub(f_term, g_term, c_term)
    fe_sub(h_term, d_term, b_term)

    fe_mul(out.x, e_term, f_term)
    fe_mul(out.y, g_term, h_term)
    fe_mul(out.z, f_term, g_term)
    fe_mul(out.t, e_term, h_term)
    return out


def _negate_point(p: ExtendedPoint) -> ExtendedPoint:
    out = _clone_point(p)
    fe_neg(out.x, p.x)
    fe_neg(out.t, p.t)
    return out


def _build_precomp() -> list[ExtendedPoint]:
    table: list[ExtendedPoint] = [BASE_POINT]
    dbl = _double_point(BASE_POINT)
    for _ in range(1, 1 << (_W - 1)):
        table.append(_add_points(table[-1], dbl))
    return table


_PRECOMP = _build_precomp()


def scalar_mult_base(scalar: int) -> ExtendedPoint:
    """Multiply the base point by ``scalar`` (reduced mod the group order)."""
    k = mod_group(scalar)
    if k == 0:
        return _clone_point(IDENTITY_POINT)

    naf: list[int] = [0] * 256
    naf_len = 0
    while k > 0:
        if k & 1:
            digit = k & _MASK
            if digit >= _HALF_W >> 1:
                digit -= _HALF_W
            naf[naf_len] = digit
            k -= digit
            naf_len += 1
        else:
            naf_len += 1
        k >>= 1

    result = _clone_point(IDENTITY_POINT)
    for i in range(naf_len - 1, -1, -1):
        result = _double_point(result)
        digit = naf[i]
        if digit > 0:
            result = _add_points(result, _PRECOMP[(digit - 1) >> 1])
        elif digit < 0:
            result = _add_points(result, _negate_point(_PRECOMP[(-digit - 1) >> 1]))
    return result


def encode_extended_point(point: ExtendedPoint) -> bytes:
    """Encode a point to 32 bytes (x recovered into the sign bit)."""
    z_inv: Fe = new_fe()
    x_norm: Fe = new_fe()
    y_norm: Fe = new_fe()
    fe_inv(z_inv, point.z)
    fe_mul(x_norm, point.x, z_inv)
    fe_mul(y_norm, point.y, z_inv)
    encoded = bytearray(32)
    fe_pack(encoded, y_norm)
    x_bytes = bytearray(32)
    fe_pack(x_bytes, x_norm)
    encoded[31] = (encoded[31] & 0x7F) | ((x_bytes[0] & 1) << 7)
    return bytes(encoded)
