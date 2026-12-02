"""XEdDSA sign/verify over X25519 keys (pure-Python Edwards math, no accelerator).

The TS selects an optional NAPI/WASM backend; Python always uses this
implementation (see ``zapy._crypto.native_backend``).
"""

from __future__ import annotations

from zapy._crypto.core.primitives import sha512
from zapy._crypto.core.random import random_bytes
from zapy._crypto.curves.ed25519 import Ed25519
from zapy._crypto.curves.x25519 import (
    clamp_curve_private_key_in_place,
    montgomery_to_edwards_public,
)
from zapy._crypto.math.edwards import encode_extended_point, scalar_mult_base
from zapy._crypto.math.le import big_int_to_bytes_le, bytes_to_big_int_le
from zapy._crypto.math.mod import mod_group
from zapy._util.bytes import assert_byte_length, concat_bytes

_PREFIX_SIGNATURE_RANDOM = bytes(
    [0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
    + [0xFF] * 20
)


def xeddsa_verify(
    curve_public_key: bytes | bytearray,
    message: bytes | bytearray,
    signature: bytes | bytearray,
) -> bool:
    """Verify an XEdDSA signature. ``False`` on shape mismatch, never throws."""
    sig = bytearray(signature)
    if len(sig) != 64:
        return False
    if sig[63] & 0x60 != 0:
        return False

    sign_bit = sig[63] & 0x80
    sig[63] &= 0x7F
    try:
        ed_public = montgomery_to_edwards_public(curve_public_key, sign_bit)
        return Ed25519.verify(message, bytes(sig), ed_public)
    except ValueError:
        return False


def xeddsa_sign(private_key: bytes | bytearray, message: bytes | bytearray) -> bytes:
    """Sign with a 32-byte X25519 private key. Randomized (64 fresh bytes)."""
    raw = bytes(private_key)
    assert_byte_length(raw, 32, f"invalid curve25519 private key length {len(raw)}")

    # DEVIATION: TS clamps the caller's buffer in place (observable aliasing
    # side effect). Python ``bytes`` are immutable, so we clamp a copy; the
    # derived scalar and signature bytes are identical.
    clamped = clamp_curve_private_key_in_place(bytearray(raw))
    private_scalar = bytes_to_big_int_le(bytes(clamped))
    encoded_public = encode_extended_point(scalar_mult_base(private_scalar))
    pub_key_sign_bit = encoded_public[31] & 0x80

    msg = bytes(message)
    random_suffix = random_bytes(64)
    pre_hash = sha512([_PREFIX_SIGNATURE_RANDOM, bytes(clamped), msg, random_suffix])
    r = mod_group(bytes_to_big_int_le(pre_hash))
    encoded_r = encode_extended_point(scalar_mult_base(r))

    h = mod_group(bytes_to_big_int_le(sha512([encoded_r, encoded_public, msg])))
    s = mod_group(r + h * private_scalar)

    encoded_s = bytearray(big_int_to_bytes_le(s, 32))
    encoded_s[31] = (encoded_s[31] & 0x7F) | pub_key_sign_bit
    return concat_bytes([encoded_r, bytes(encoded_s)])
