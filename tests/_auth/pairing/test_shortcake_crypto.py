"""Port of ``src/auth/pairing/__tests__/shortcake-crypto.test.ts``."""

from __future__ import annotations

import pytest

from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import aes_gcm_decrypt, sha256
from zapy._crypto.core.random import random_bytes
from zapy._crypto.curves.x25519 import X25519
from zapy._proto import WAProto_pb2
from zapy._util.bytes import concat_bytes
from zapy._auth.pairing.pairing_code_crypto import encode_bytes_to_crockford
from zapy._auth.pairing.shortcake_crypto import (
    decode_primary_ephemeral_identity,
    derive_encryption_key,
    derive_verification_code,
    encrypt_pairing_request,
    generate_companion_ephemeral_identity,
)

DEVICE_TYPE = int(WAProto_pb2.DeviceProps.PlatformType.Value("CHROME"))


def test_companion_identity_carries_verifiable_commitment() -> None:
    companion = generate_companion_ephemeral_identity(
        ref="test-ref", device_type=DEVICE_TYPE
    )

    assert len(companion.key_pair.pub_key) == 32
    assert len(companion.companion_nonce) == 32
    assert len(companion.commitment_hash) == 32
    assert len(companion.prologue_payload_bytes) > 0

    prologue = WAProto_pb2.ProloguePayload.FromString(companion.prologue_payload_bytes)
    assert bytes(prologue.companionEphemeralIdentity) == (
        companion.companion_ephemeral_identity_bytes
    )
    assert bytes(prologue.commitment.hash) == companion.commitment_hash
    assert sha256(
        concat_bytes(
            [companion.companion_ephemeral_identity_bytes, companion.companion_nonce]
        )
    ) == companion.commitment_hash


def test_verification_code_is_deterministic_and_matches_manual_derivation() -> None:
    companion_nonce = random_bytes(32)
    primary_pub = X25519.generate_key_pair().pub_key
    primary_nonce = random_bytes(32)
    primary_bytes = bytes(
        WAProto_pb2.PrimaryEphemeralIdentity(
            publicKey=primary_pub, nonce=primary_nonce
        ).SerializeToString()
    )

    primary = decode_primary_ephemeral_identity(primary_bytes)
    code = derive_verification_code(companion_nonce, primary)
    assert len(code) == 8
    assert derive_verification_code(companion_nonce, primary) == code

    digest = sha256(concat_bytes([companion_nonce, primary_pub]))
    expected = bytes(primary_nonce[i] ^ digest[i] for i in range(5))
    assert code == encode_bytes_to_crockford(expected)


def test_encryption_key_agrees_with_primary_side_ecdh() -> None:
    companion_kp = X25519.generate_key_pair()
    primary_kp = X25519.generate_key_pair()
    ref = "ecdh-ref"

    companion_key = derive_encryption_key(
        companion_priv_key=companion_kp.priv_key,
        primary_public_key=primary_kp.pub_key,
        device_type=DEVICE_TYPE,
        ref=ref,
    )

    shared_from_primary = X25519.scalar_mult(primary_kp.priv_key, companion_kp.pub_key)
    salt = f"Companion Pairing {DEVICE_TYPE} with ref {ref}".encode("utf-8")
    info = b"Pairing Information Encryption Key"
    assert companion_key == hkdf(shared_from_primary, salt, info, 32)


def test_pairing_request_envelope_round_trips() -> None:
    key = random_bytes(32)
    plaintext = b"pairing-data"

    envelope_bytes = encrypt_pairing_request(key, plaintext)
    envelope = WAProto_pb2.EncryptedPairingRequest.FromString(envelope_bytes)
    assert len(bytes(envelope.iv)) == 12
    assert len(bytes(envelope.encryptedPayload)) >= len(plaintext)

    decrypted = aes_gcm_decrypt(
        key, bytes(envelope.iv), bytes(envelope.encryptedPayload)
    )
    assert decrypted == plaintext


def test_decode_rejects_malformed_primary_identity() -> None:
    bad_public = bytes(
        WAProto_pb2.PrimaryEphemeralIdentity(
            publicKey=bytes(8), nonce=bytes(32)
        ).SerializeToString()
    )
    with pytest.raises(ValueError, match="publicKey must be 32 bytes"):
        decode_primary_ephemeral_identity(bad_public)
