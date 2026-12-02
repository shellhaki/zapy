"""Companion-side pairing cryptography (mirrors ``pairing/companion-host.ts``).

QR parsing/creation helpers plus the primary-side link-code handshake steps.
"""

from __future__ import annotations

from dataclasses import dataclass

from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import (
    aes_ctr_decrypt,
    aes_ctr_encrypt,
    aes_gcm_decrypt,
    pbkdf2_sha256,
)
from zapy._crypto.core.random import random_bytes
from zapy._crypto.curves.types import SignalKeyPair
from zapy._crypto.curves.x25519 import X25519
from zapy._protocol.auth import WA_PAIRING_KDF_INFO
from zapy._proto import WAProto_pb2
from zapy._signal.attestation import (
    compute_adv_identity_hmac as _compute_hmac,
)
from zapy._signal.attestation import (
    generate_device_identity_account_signature as _generate_account_sig,
)
from zapy._signal.attestation import sign_key_index_list
from zapy._crypto.core.keys import to_raw_pub_key
from zapy._util.bytes import concat_bytes, decode_base64_url, uint8_equal

_PEM_HKDF_INFO = b"Canonical Ent Companion Nonce Encrypt"
PBKDF2_ITERATIONS = 131_072
_PAIRING_AES_KEY_BYTES = 32


@dataclass(frozen=True, slots=True)
class ParsedCompanionQr:
    """Fields decoded from a companion pairing QR string."""

    ref: str
    noise_public_key: bytes
    identity_public_key: bytes
    adv_secret_key: bytes
    platform: str


def parse_companion_qr(qr: str) -> ParsedCompanionQr:
    """Parse a companion QR (``ref`` may itself contain commas)."""
    parts = qr.split(",")
    if len(parts) < 5:
        raise ValueError(
            f"companion qr must have at least 5 comma-separated parts, got {len(parts)}"
        )
    platform = parts[-1]
    adv_secret_b64 = parts[-2]
    identity_pub_b64 = parts[-3]
    noise_pub_b64 = parts[-4]
    ref = ",".join(parts[: len(parts) - 4])
    return ParsedCompanionQr(
        ref=ref,
        noise_public_key=decode_base64_url(noise_pub_b64, "companionQr.noisePublicKey"),
        identity_public_key=decode_base64_url(
            identity_pub_b64, "companionQr.identityPublicKey"
        ),
        adv_secret_key=decode_base64_url(adv_secret_b64, "companionQr.advSecretKey"),
        platform=platform,
    )


@dataclass(frozen=True, slots=True)
class SignedCompanionIdentity:
    """`ADVSignedDeviceIdentityHMAC` + `ADVSignedKeyIndexList` bytes for pairing."""

    device_identity_bytes: bytes
    key_index_list_bytes: bytes


async def build_signed_key_index_list(
    *,
    account_identity_key_pair: SignalKeyPair,
    raw_id: int,
    current_index: int,
    timestamp_seconds: int,
    valid_indexes: list[int],
) -> bytes:
    """Account-signed ``ADVSignedKeyIndexList`` for the current device set."""
    details = WAProto_pb2.ADVKeyIndexList(
        rawId=raw_id,
        timestamp=timestamp_seconds,
        currentIndex=current_index,
        validIndexes=list(valid_indexes),
    ).SerializeToString()
    account_signature = sign_key_index_list(bytes(details), account_identity_key_pair)
    return bytes(
        WAProto_pb2.ADVSignedKeyIndexList(
            details=bytes(details), accountSignature=account_signature
        ).SerializeToString()
    )


async def build_signed_companion_identity(
    *,
    account_identity_key_pair: SignalKeyPair,
    companion_identity_public_key: bytes | bytearray,
    adv_secret_key: bytes | bytearray,
    raw_id: int,
    key_index: int,
    timestamp_seconds: int,
    valid_indexes: list[int],
) -> SignedCompanionIdentity:
    """Signed device identity + key-index list for a linking companion."""
    account_signature_key = to_raw_pub_key(bytes(account_identity_key_pair.pub_key))

    details = bytes(
        WAProto_pb2.ADVDeviceIdentity(
            rawId=raw_id, timestamp=timestamp_seconds, keyIndex=key_index
        ).SerializeToString()
    )
    account_signature = _generate_account_sig(
        details, bytes(companion_identity_public_key), account_identity_key_pair
    )
    signed_identity = bytes(
        WAProto_pb2.ADVSignedDeviceIdentity(
            details=details,
            accountSignatureKey=account_signature_key,
            accountSignature=account_signature,
        ).SerializeToString()
    )
    hmac = _compute_hmac(bytes(adv_secret_key), signed_identity)
    signed_hmac = WAProto_pb2.ADVSignedDeviceIdentityHMAC(
        details=signed_identity, hmac=hmac
    )
    device_identity_bytes = bytes(signed_hmac.SerializeToString())
    key_index_list_bytes = await build_signed_key_index_list(
        account_identity_key_pair=account_identity_key_pair,
        raw_id=raw_id,
        current_index=key_index,
        timestamp_seconds=timestamp_seconds,
        valid_indexes=valid_indexes,
    )
    return SignedCompanionIdentity(
        device_identity_bytes=device_identity_bytes,
        key_index_list_bytes=key_index_list_bytes,
    )


def derive_pem_key(
    adv_secret_key: bytes | bytearray, companion_noise_public_key: bytes | bytearray
) -> bytes:
    """Derive the `<pem>` AES-GCM key shipped in the pair-device upload."""
    return hkdf(
        bytes(adv_secret_key), bytes(companion_noise_public_key), _PEM_HKDF_INFO, 32
    )


@dataclass(frozen=True, slots=True)
class LinkCodePrimaryHello:
    """Primary-side link-code handshake state after step 1."""

    primary_ephemeral_key_pair: SignalKeyPair
    wrapped_primary_ephemeral_pub: bytes
    shared_ephemeral: bytes


async def prepare_primary_hello(
    *, pairing_code: str, wrapped_companion_ephemeral_pub: bytes | bytearray
) -> LinkCodePrimaryHello:
    """Unwrap the companion ephemeral and generate the primary side."""
    wrapped = bytes(wrapped_companion_ephemeral_pub)
    if len(wrapped) < 48:
        raise ValueError(
            f"wrapped companion ephemeral pub too short: {len(wrapped)} bytes"
        )
    code_bytes = pairing_code.encode("utf-8")
    companion_cipher_key = pbkdf2_sha256(
        code_bytes, wrapped[:32], PBKDF2_ITERATIONS, _PAIRING_AES_KEY_BYTES
    )
    companion_ephemeral_pub = aes_ctr_decrypt(
        companion_cipher_key, wrapped[32:48], wrapped[48:]
    )

    primary_ephemeral_key_pair = X25519.generate_key_pair()
    salt = random_bytes(32)
    counter = random_bytes(16)
    primary_cipher_key = pbkdf2_sha256(
        code_bytes, salt, PBKDF2_ITERATIONS, _PAIRING_AES_KEY_BYTES
    )
    encrypted = aes_ctr_encrypt(
        primary_cipher_key, counter, primary_ephemeral_key_pair.pub_key
    )
    shared_ephemeral = X25519.scalar_mult(
        primary_ephemeral_key_pair.priv_key, companion_ephemeral_pub
    )
    return LinkCodePrimaryHello(
        primary_ephemeral_key_pair=primary_ephemeral_key_pair,
        wrapped_primary_ephemeral_pub=concat_bytes([salt, counter, encrypted]),
        shared_ephemeral=shared_ephemeral,
    )


async def complete_primary_handshake(
    *,
    shared_ephemeral: bytes | bytearray,
    wrapped_key_bundle: bytes | bytearray,
    companion_identity_pub: bytes | bytearray,
    primary_identity_key_pair: SignalKeyPair,
) -> bytes:
    """Decrypt the companion-finish bundle and derive the shared ADV secret."""
    wrapped = bytes(wrapped_key_bundle)
    bundle_encryption_key = hkdf(
        bytes(shared_ephemeral),
        wrapped[:32],
        WA_PAIRING_KDF_INFO["LINK_CODE_BUNDLE"],
        32,
    )
    plaintext_bundle = aes_gcm_decrypt(
        bundle_encryption_key, wrapped[32:44], wrapped[44:]
    )
    bundle_companion_identity = plaintext_bundle[:32]
    bundle_primary_identity = plaintext_bundle[32:64]
    bundle_secret = plaintext_bundle[64:]

    raw_companion_identity = to_raw_pub_key(bytes(companion_identity_pub))
    raw_primary = to_raw_pub_key(bytes(primary_identity_key_pair.pub_key))
    if not uint8_equal(bundle_primary_identity, raw_primary):
        raise ValueError("link-code bundle primary identity mismatch")
    if not uint8_equal(bundle_companion_identity, raw_companion_identity):
        raise ValueError("link-code bundle companion identity mismatch")

    shared_identity = X25519.scalar_mult(
        bytes(primary_identity_key_pair.priv_key), raw_companion_identity
    )
    return hkdf(
        concat_bytes([bytes(shared_ephemeral), shared_identity, bundle_secret]),
        None,
        WA_PAIRING_KDF_INFO["ADV_SECRET"],
        32,
    )
