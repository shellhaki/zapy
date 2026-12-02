"""Key-pair container and PKCS#8 helpers."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class SignalKeyPair:
    """An X25519/Ed25519 key pair: 32-byte public key, 32-byte private key."""

    pub_key: bytes
    priv_key: bytes


def pkcs8_from_raw_private(prefix: bytes | bytearray, raw: bytes | bytearray) -> bytes:
    """Concatenate a DER PKCS#8 prefix with the raw private key."""
    return bytes(prefix) + bytes(raw)
