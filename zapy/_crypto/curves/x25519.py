"""X25519 key agreement backed by ``cryptography`` (sync, like the TS native path)."""

from __future__ import annotations

import logging

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from zapy._crypto.curves.types import SignalKeyPair
from zapy._crypto.math.constants import FE_ONE
from zapy._crypto.math.fe import (
    fe_add,
    fe_from_bytes,
    fe_inv,
    fe_mul,
    fe_pack,
    fe_sub,
)
from zapy._crypto.math.types import new_fe
from zapy._util.bytes import assert_byte_length

logger = logging.getLogger("zapy._crypto.x25519")


def clamp_curve_private_key_in_place(private_key: bytearray) -> bytearray:
    """Apply curve25519 clamping in place; returns the same buffer. Throws on length."""
    assert_byte_length(
        private_key, 32, f"invalid curve25519 private key length {len(private_key)}"
    )
    private_key[0] &= 248
    private_key[31] &= 127
    private_key[31] |= 64
    return private_key


def _is_field_p_minus_1(data: bytes | bytearray) -> bool:
    if data[0] != 0xEC or (data[31] & 0x7F) != 0x7F:
        return False
    return all(byte == 0xFF for byte in data[1:31])


def montgomery_to_edwards_public(
    curve_public_key: bytes | bytearray, sign_bit: int
) -> bytes:
    """Convert a Montgomery public key to Edwards form for XEdDSA verification.

    Throws on the field-``p-1`` low-order point.
    """
    raw = bytes(curve_public_key)
    assert_byte_length(raw, 32, f"invalid curve25519 public key length {len(raw)}")
    if _is_field_p_minus_1(raw):
        raise ValueError("invalid curve25519 low-order public key")
    u = new_fe()
    m1 = new_fe()
    m2 = new_fe()
    m3 = new_fe()
    fe_from_bytes(u, raw)
    fe_sub(m1, u, FE_ONE)
    fe_add(m2, u, FE_ONE)
    fe_inv(m3, m2)
    fe_mul(m1, m1, m3)
    encoded = bytearray(32)
    fe_pack(encoded, m1)
    encoded[31] = (encoded[31] & 0x7F) | (sign_bit & 0x80)
    return bytes(encoded)


class X25519:
    """X25519 key-pair generation and Diffie-Hellman scalar multiplication."""

    @staticmethod
    def generate_key_pair() -> SignalKeyPair:
        """Generate a fresh X25519 key pair."""
        private = X25519PrivateKey.generate()
        public = private.public_key()
        return SignalKeyPair(
            pub_key=public.public_bytes(Encoding.Raw, PublicFormat.Raw),
            priv_key=private.private_bytes(
                Encoding.Raw, PrivateFormat.Raw, NoEncryption()
            ),
        )

    @staticmethod
    def key_pair_from_private_key(priv_key: bytes | bytearray) -> SignalKeyPair:
        """Derive the matching public key from a 32-byte private key."""
        raw = bytes(priv_key)
        assert_byte_length(raw, 32, "x25519 private key must be 32 bytes")
        public = X25519PrivateKey.from_private_bytes(raw).public_key()
        return SignalKeyPair(
            pub_key=public.public_bytes(Encoding.Raw, PublicFormat.Raw),
            priv_key=raw,
        )

    @staticmethod
    def scalar_mult(priv_key: bytes | bytearray, pub_key: bytes | bytearray) -> bytes:
        """Compute the X25519 shared secret."""
        private_raw = bytes(priv_key)
        public_raw = bytes(pub_key)
        assert_byte_length(private_raw, 32, "x25519 private key must be 32 bytes")
        assert_byte_length(public_raw, 32, "x25519 public key must be 32 bytes")
        try:
            private = X25519PrivateKey.from_private_bytes(private_raw)
            public = X25519PublicKey.from_public_bytes(public_raw)
        except (InvalidKey, ValueError) as error:
            logger.debug("x25519.key_exchange_invalid", extra={"error": str(error)})
            raise ValueError(f"invalid x25519 key material: {error}") from error
        return private.exchange(public)
