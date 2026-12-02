"""Port of ``src/crypto/curves/__tests__/curves.test.ts``."""

from __future__ import annotations

from typing import Any

import pytest

from zapy._crypto.curves.ed25519 import Ed25519
from zapy._crypto.curves.x25519 import (
    X25519,
    clamp_curve_private_key_in_place,
    montgomery_to_edwards_public,
)
from zapy._util.bytes import bytes_to_hex, hex_to_bytes

_U9_EXPECTED = (
    "58" + "66" * 31
)


def test_x25519_scalar_mult_is_symmetric() -> None:
    alice = X25519.generate_key_pair()
    bob = X25519.generate_key_pair()
    shared_a = X25519.scalar_mult(alice.priv_key, bob.pub_key)
    shared_b = X25519.scalar_mult(bob.priv_key, alice.pub_key)
    assert shared_a == shared_b
    assert len(shared_a) == 32


def test_x25519_fixed_vector(crypto_vectors: dict[str, Any]) -> None:
    section = crypto_vectors["x25519"]
    priv_a = hex_to_bytes(section["priv_a"])
    pub_b = hex_to_bytes(section["pub_b"])
    derived = X25519.key_pair_from_private_key(priv_a)
    assert bytes_to_hex(derived.pub_key) == section["pub_a"]
    assert bytes_to_hex(X25519.scalar_mult(priv_a, pub_b)) == section["shared"]


def test_x25519_key_derivation_is_stable(crypto_vectors: dict[str, Any]) -> None:
    pair = X25519.generate_key_pair()
    derived = X25519.key_pair_from_private_key(pair.priv_key)
    assert derived.priv_key == pair.priv_key
    assert derived.pub_key == pair.pub_key

    clamped = clamp_curve_private_key_in_place(bytearray(b"\xff" * 32))
    assert bytes_to_hex(clamped) == crypto_vectors["x25519"]["clamped_ff"]
    assert clamped[0] & 0b111 == 0
    assert clamped[31] & 0b0100_0000 == 0b0100_0000


def test_montgomery_rejects_p_minus_1(crypto_vectors: dict[str, Any]) -> None:
    canonical = bytearray(32)
    canonical[0] = 0xEC
    canonical[1:31] = b"\xff" * 30
    canonical[31] = 0x7F
    with pytest.raises(ValueError, match="low-order"):
        montgomery_to_edwards_public(canonical, 0)

    non_canonical = bytearray(canonical)
    non_canonical[31] = 0xFF
    with pytest.raises(ValueError, match="low-order"):
        montgomery_to_edwards_public(non_canonical, 0)

    thrown = crypto_vectors["errors"]
    assert thrown["x25519.p1"] == "invalid curve25519 low-order public key"
    assert thrown["x25519.p1nc"] == "invalid curve25519 low-order public key"


def test_montgomery_converts_base_point() -> None:
    base_u = bytearray(32)
    base_u[0] = 9
    result = montgomery_to_edwards_public(base_u, 0)
    assert bytes_to_hex(result) == _U9_EXPECTED
    assert montgomery_to_edwards_public(base_u, 0) == result


def test_ed25519_sign_and_verify() -> None:
    pair = Ed25519.generate_key_pair()
    message = bytes([1, 2, 3, 4])
    signature = Ed25519.sign(message, pair.priv_key)
    assert len(signature) == 64
    assert Ed25519.verify(message, signature, pair.pub_key) is True
    assert Ed25519.verify(bytes([9]), signature, pair.pub_key) is False


def test_ed25519_fixed_vector(crypto_vectors: dict[str, Any]) -> None:
    section = crypto_vectors["ed25519"]
    seed = hex_to_bytes(section["seed"])
    pub = hex_to_bytes(section["pub"])
    msg = hex_to_bytes(section["msg"])
    assert bytes_to_hex(Ed25519.sign(msg, seed)) == section["sig"]
    assert Ed25519.verify(msg, hex_to_bytes(section["sig"]), pub) is True
