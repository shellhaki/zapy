"""Port of ``src/crypto/__tests__/crypto.test.ts`` (barrel surface)."""

from __future__ import annotations

from zapy._crypto import Ed25519, X25519, hkdf, random_bytes


def test_crypto_barrel_exports_primary_apis() -> None:
    assert len(random_bytes(16)) == 16
    assert len(hkdf(bytes([1]) * 32, None, b"info", 32)) == 32
    assert len(X25519.generate_key_pair().pub_key) == 32
    assert len(Ed25519.generate_key_pair().pub_key) == 32
