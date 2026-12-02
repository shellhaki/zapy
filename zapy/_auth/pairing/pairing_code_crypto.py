"""Link-code pairing crypto (mirrors ``pairing-code-crypto.ts``).

Crockford base-32 pairing codes, PBKDF2-wrapped ephemeral keys, and the
HKDF-bound key bundle + ADV secret. All synchronous (randomness is fast).
"""

from __future__ import annotations

from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import (
    aes_ctr_decrypt,
    aes_ctr_encrypt,
    aes_gcm_encrypt,
    pbkdf2_sha256,
)
from zapy._crypto.core.random import random_bytes
from zapy._crypto.curves.types import SignalKeyPair
from zapy._crypto.curves.x25519 import X25519
from zapy._protocol.auth import WA_PAIRING_KDF_INFO
from zapy._util.bytes import concat_bytes

CROCKFORD_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTVWXYZ"
PBKDF2_ITERATIONS = 2 << 16
_PAIRING_AES_KEY_BYTES = 32


def encode_bytes_to_crockford(data: bytes | bytearray) -> str:
    """Encode bytes as Crockford base-32 (no padding, no checksum)."""
    raw = bytes(data)
    bit_count = 0
    value = 0
    out: list[str] = []
    for byte in raw:
        value = (value << 8) | byte
        bit_count += 8
        while bit_count >= 5:
            out.append(CROCKFORD_ALPHABET[(value >> (bit_count - 5)) & 31])
            bit_count -= 5
    if bit_count > 0:
        out.append(CROCKFORD_ALPHABET[(value << (5 - bit_count)) & 31])
    return "".join(out)


def normalize_custom_pairing_code(code: str) -> str:
    """Strip dashes, uppercase, and validate an 8-char Crockford code."""
    stripped = code.replace("-", "").upper()
    if len(stripped) != 8:
        raise ValueError(
            f"custom pairing code must be 8 characters, got {len(stripped)}"
        )
    for char in stripped:
        if char not in CROCKFORD_ALPHABET:
            raise ValueError(
                f'custom pairing code contains invalid character "{char}" '
                f"(allowed: {CROCKFORD_ALPHABET})"
            )
    return stripped


def create_companion_hello(
    custom_code: str | None = None,
) -> tuple[str, SignalKeyPair, bytes]:
    """Create a pairing code plus a PBKDF2-wrapped ephemeral public key.

    Returns ``(pairing_code, companion_ephemeral_key_pair, wrapped_pub)`` where
    ``wrapped_pub`` is ``salt(32) ‖ counter(16) ‖ aesCtr(pubkey)``.
    """
    normalized = normalize_custom_pairing_code(custom_code) if custom_code else None
    companion_ephemeral_key_pair = X25519.generate_key_pair()
    salt = random_bytes(32)
    counter = random_bytes(16)
    code_bytes = None if normalized is not None else random_bytes(5)
    pairing_code = normalized if normalized is not None else encode_bytes_to_crockford(
        code_bytes or b""
    )
    cipher_key = pbkdf2_sha256(
        pairing_code.encode("utf-8"), salt, PBKDF2_ITERATIONS, _PAIRING_AES_KEY_BYTES
    )
    encrypted = aes_ctr_encrypt(
        cipher_key, counter, companion_ephemeral_key_pair.pub_key
    )
    wrapped = concat_bytes([salt, counter, encrypted])
    return pairing_code, companion_ephemeral_key_pair, wrapped


def complete_companion_finish(
    *,
    pairing_code: str,
    wrapped_primary_ephemeral_pub: bytes | bytearray,
    primary_identity_pub: bytes | bytearray,
    companion_ephemeral_priv_key: bytes | bytearray,
    registration_identity_key_pair: SignalKeyPair,
) -> tuple[bytes, bytes, bytes]:
    """Finish pairing: unwrap the primary ephemeral, derive bundle + ADV secret.

    Returns ``(wrapped_key_bundle, companion_identity_public, adv_secret)``.
    """
    wrapped = bytes(wrapped_primary_ephemeral_pub)
    if len(wrapped) <= 48:
        raise ValueError("invalid wrapped primary payload")
    pairing_cipher_key = pbkdf2_sha256(
        pairing_code.encode("utf-8"),
        wrapped[:32],
        PBKDF2_ITERATIONS,
        _PAIRING_AES_KEY_BYTES,
    )
    primary_ephemeral_pub = aes_ctr_decrypt(
        pairing_cipher_key, wrapped[32:48], wrapped[48:]
    )
    if not primary_ephemeral_pub:
        raise ValueError("empty primary ephemeral public key")

    shared_ephemeral = X25519.scalar_mult(
        companion_ephemeral_priv_key, primary_ephemeral_pub
    )
    shared_identity = X25519.scalar_mult(
        registration_identity_key_pair.priv_key, bytes(primary_identity_pub)
    )
    bundle_salt = random_bytes(32)
    bundle_secret = random_bytes(32)
    bundle_iv = random_bytes(12)

    bundle_encryption_key = hkdf(
        shared_ephemeral, bundle_salt, WA_PAIRING_KDF_INFO["LINK_CODE_BUNDLE"], 32
    )
    plaintext_bundle = concat_bytes(
        [
            registration_identity_key_pair.pub_key,
            bytes(primary_identity_pub),
            bundle_secret,
        ]
    )
    encrypted_bundle = aes_gcm_encrypt(
        bundle_encryption_key, bundle_iv, plaintext_bundle
    )
    wrapped_key_bundle = concat_bytes([bundle_salt, bundle_iv, encrypted_bundle])
    adv_secret = hkdf(
        concat_bytes([shared_ephemeral, shared_identity, bundle_secret]),
        None,
        WA_PAIRING_KDF_INFO["ADV_SECRET"],
        32,
    )
    return wrapped_key_bundle, bytes(registration_identity_key_pair.pub_key), adv_secret
