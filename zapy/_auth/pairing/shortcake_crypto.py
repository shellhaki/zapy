"""Shortcake companion-linking crypto (mirrors ``shortcake-crypto.ts``).

Commit-reveal nonces, verification codes, and the AES-GCM pairing envelope.
Synchronous throughout.
"""

from __future__ import annotations

from dataclasses import dataclass

from zapy._auth.pairing.pairing_code_crypto import encode_bytes_to_crockford
from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import aes_gcm_encrypt, sha256
from zapy._crypto.core.random import random_bytes
from zapy._crypto.curves.types import SignalKeyPair
from zapy._crypto.curves.x25519 import X25519
from zapy._proto import WAProto_pb2
from zapy._util.bytes import concat_bytes

_NONCE_BYTES = 32
_VERIFICATION_CODE_BYTES = 5
_GCM_IV_BYTES = 12
_ENCRYPTION_KEY_BYTES = 32
_EPHEMERAL_PUBLIC_KEY_BYTES = 32

_ENCRYPTION_KEY_INFO = b"Pairing Information Encryption Key"


@dataclass(frozen=True, slots=True)
class ShortcakePrimaryEphemeralIdentity:
    """The primary's ephemeral public key plus its 32-byte nonce."""

    public_key: bytes
    nonce: bytes


@dataclass(frozen=True, slots=True)
class ShortcakeCompanionEphemeralIdentity:
    """The companion's committed ephemeral identity (private half stays in memory)."""

    key_pair: SignalKeyPair
    companion_nonce: bytes
    companion_ephemeral_identity_bytes: bytes
    commitment_hash: bytes
    prologue_payload_bytes: bytes


def generate_companion_ephemeral_identity(
    ref: str, device_type: int
) -> ShortcakeCompanionEphemeralIdentity:
    """Create the companion identity, commitment hash, and prologue payload."""
    key_pair = X25519.generate_key_pair()
    companion_nonce = random_bytes(_NONCE_BYTES)
    identity_bytes = WAProto_pb2.CompanionEphemeralIdentity(
        publicKey=key_pair.pub_key, deviceType=device_type, ref=ref
    ).SerializeToString()
    commitment_hash = sha256(concat_bytes([identity_bytes, companion_nonce]))
    prologue_bytes = WAProto_pb2.ProloguePayload(
        companionEphemeralIdentity=identity_bytes,
        commitment=WAProto_pb2.CompanionCommitment(hash=commitment_hash),
    ).SerializeToString()
    return ShortcakeCompanionEphemeralIdentity(
        key_pair=key_pair,
        companion_nonce=companion_nonce,
        companion_ephemeral_identity_bytes=bytes(identity_bytes),
        commitment_hash=commitment_hash,
        prologue_payload_bytes=bytes(prologue_bytes),
    )


def decode_primary_ephemeral_identity(
    data: bytes | bytearray,
) -> ShortcakePrimaryEphemeralIdentity:
    """Parse and validate a primary ephemeral identity proto."""
    decoded = WAProto_pb2.PrimaryEphemeralIdentity.FromString(bytes(data))
    public_key = bytes(decoded.publicKey)
    nonce = bytes(decoded.nonce)
    if len(public_key) != _EPHEMERAL_PUBLIC_KEY_BYTES:
        raise ValueError(
            "shortcake: PrimaryEphemeralIdentity.publicKey must be 32 bytes"
        )
    if len(nonce) != _NONCE_BYTES:
        raise ValueError("shortcake: PrimaryEphemeralIdentity.nonce must be 32 bytes")
    return ShortcakePrimaryEphemeralIdentity(public_key=public_key, nonce=nonce)


def derive_verification_code(
    companion_nonce: bytes | bytearray, primary: ShortcakePrimaryEphemeralIdentity
) -> str:
    """8-char code both devices display: Crockford of XORed nonces."""
    digest = sha256(concat_bytes([bytes(companion_nonce), primary.public_key]))
    code = bytes(primary.nonce[i] ^ digest[i] for i in range(_VERIFICATION_CODE_BYTES))
    return encode_bytes_to_crockford(code)


def derive_encryption_key(
    *,
    companion_priv_key: bytes | bytearray,
    primary_public_key: bytes | bytearray,
    device_type: int,
    ref: str,
) -> bytes:
    """ECDH + HKDF pairing-request key, salted with device type and ref."""
    shared = X25519.scalar_mult(bytes(companion_priv_key), bytes(primary_public_key))
    salt = f"Companion Pairing {device_type} with ref {ref}".encode("utf-8")
    return hkdf(shared, salt, _ENCRYPTION_KEY_INFO, _ENCRYPTION_KEY_BYTES)


def encrypt_pairing_request(
    encryption_key: bytes | bytearray, plaintext: bytes | bytearray
) -> bytes:
    """Wrap the pairing request in an ``EncryptedPairingRequest`` envelope."""
    key = bytes(encryption_key)
    if len(key) != _ENCRYPTION_KEY_BYTES:
        raise ValueError("shortcake: encryption key must be 32 bytes")
    iv = random_bytes(_GCM_IV_BYTES)
    encrypted_payload = aes_gcm_encrypt(key, iv, bytes(plaintext))
    return bytes(
        WAProto_pb2.EncryptedPairingRequest(
            encryptedPayload=encrypted_payload, iv=iv
        ).SerializeToString()
    )
