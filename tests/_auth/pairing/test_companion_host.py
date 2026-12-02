"""Port of ``src/auth/pairing/__tests__/companion-host.test.ts``."""

from __future__ import annotations

import pytest

from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.keys import to_raw_pub_key, to_serialized_pub_key
from zapy._crypto.core.primitives import (
    aes_ctr_decrypt,
    aes_ctr_encrypt,
    aes_gcm_encrypt,
)
from zapy._crypto.core.random import random_bytes
from zapy._crypto.curves.x25519 import X25519
from zapy._protocol.auth import WA_PAIRING_KDF_INFO
from zapy._proto import WAProto_pb2
from zapy._signal.attestation import (
    compute_adv_identity_hmac,
    verify_device_identity_account_signature,
    verify_key_index_list_signature,
)
from zapy._util.bytes import bytes_to_base64_urlsafe, concat_bytes, uint8_equal
from zapy._auth.pairing.companion_host import (
    PBKDF2_ITERATIONS,
    build_signed_companion_identity,
    complete_primary_handshake,
    parse_companion_qr,
    prepare_primary_hello,
)
from zapy._crypto.core.primitives import pbkdf2_sha256


def test_parse_companion_qr_splits_trailing_fields() -> None:
    qr = ",".join(
        [
            "ref,with,commas",
            bytes_to_base64_urlsafe(bytes([1, 2, 3])),
            bytes_to_base64_urlsafe(bytes([4, 5, 6])),
            bytes_to_base64_urlsafe(bytes([7, 8, 9])),
            "CHROME",
        ]
    )
    parsed = parse_companion_qr(qr)
    assert parsed.ref == "ref,with,commas"
    assert parsed.platform == "CHROME"
    assert parsed.noise_public_key == bytes([1, 2, 3])
    assert parsed.identity_public_key == bytes([4, 5, 6])
    assert parsed.adv_secret_key == bytes([7, 8, 9])


def test_parse_companion_qr_rejects_too_few_fields() -> None:
    with pytest.raises(ValueError, match="at least 5"):
        parse_companion_qr("a,b,c")


async def test_signed_companion_identity_verifies() -> None:
    account_identity_key_pair = X25519.generate_key_pair()
    companion_identity_key_pair = X25519.generate_key_pair()
    adv_secret_key = X25519.generate_key_pair().priv_key
    companion_identity_public_key = companion_identity_key_pair.pub_key

    signed = await build_signed_companion_identity(
        account_identity_key_pair=account_identity_key_pair,
        companion_identity_public_key=companion_identity_public_key,
        adv_secret_key=adv_secret_key,
        raw_id=12_345,
        key_index=1,
        timestamp_seconds=1_700_000_000,
        valid_indexes=[0, 1],
    )

    wrapped = WAProto_pb2.ADVSignedDeviceIdentityHMAC.FromString(
        signed.device_identity_bytes
    )
    wrapped_details = bytes(wrapped.details)
    expected_hmac = compute_adv_identity_hmac(adv_secret_key, wrapped_details)
    assert uint8_equal(expected_hmac, bytes(wrapped.hmac))

    signed_msg = WAProto_pb2.ADVSignedDeviceIdentity.FromString(wrapped_details)
    assert verify_device_identity_account_signature(
        bytes(signed_msg.details),
        bytes(signed_msg.accountSignature),
        companion_identity_public_key,
        bytes(signed_msg.accountSignatureKey),
    )

    signed_list = WAProto_pb2.ADVSignedKeyIndexList.FromString(
        signed.key_index_list_bytes
    )
    assert verify_key_index_list_signature(
        bytes(signed_list.details),
        bytes(signed_list.accountSignature),
        to_serialized_pub_key(account_identity_key_pair.pub_key),
    )


def _wrap_ephemeral_sync(code: str, ephemeral_pub: bytes) -> bytes:
    salt = random_bytes(32)
    counter = random_bytes(16)
    key = pbkdf2_sha256(code.encode("utf-8"), salt, PBKDF2_ITERATIONS, 32)
    return concat_bytes([salt, counter, aes_ctr_encrypt(key, counter, ephemeral_pub)])


async def test_link_code_primary_handshake_matches_companion() -> None:
    code = "ABCD2345"
    companion_ephemeral = X25519.generate_key_pair()
    companion_identity = X25519.generate_key_pair()
    primary_identity = X25519.generate_key_pair()

    wrapped_companion = _wrap_ephemeral_sync(code, companion_ephemeral.pub_key)
    prepared = await prepare_primary_hello(
        pairing_code=code, wrapped_companion_ephemeral_pub=wrapped_companion
    )

    pkey = pbkdf2_sha256(
        code.encode(),
        prepared.wrapped_primary_ephemeral_pub[:32],
        PBKDF2_ITERATIONS,
        32,
    )
    primary_ephemeral_pub = aes_ctr_decrypt(
        pkey,
        prepared.wrapped_primary_ephemeral_pub[32:48],
        prepared.wrapped_primary_ephemeral_pub[48:],
    )
    shared_ephemeral_companion = X25519.scalar_mult(
        companion_ephemeral.priv_key, primary_ephemeral_pub
    )
    shared_identity_companion = X25519.scalar_mult(
        companion_identity.priv_key, to_raw_pub_key(primary_identity.pub_key)
    )
    bundle_salt = random_bytes(32)
    bundle_iv = random_bytes(12)
    bundle_secret = random_bytes(32)
    bundle_key = hkdf(
        shared_ephemeral_companion,
        bundle_salt,
        WA_PAIRING_KDF_INFO["LINK_CODE_BUNDLE"],
        32,
    )
    plaintext_bundle = concat_bytes(
        [
            companion_identity.pub_key,
            to_raw_pub_key(primary_identity.pub_key),
            bundle_secret,
        ]
    )
    encrypted_bundle = aes_gcm_encrypt(bundle_key, bundle_iv, plaintext_bundle)
    wrapped_key_bundle = concat_bytes([bundle_salt, bundle_iv, encrypted_bundle])
    adv_secret_companion = hkdf(
        concat_bytes(
            [shared_ephemeral_companion, shared_identity_companion, bundle_secret]
        ),
        None,
        WA_PAIRING_KDF_INFO["ADV_SECRET"],
        32,
    )

    assert uint8_equal(prepared.shared_ephemeral, shared_ephemeral_companion)

    adv_secret_primary = await complete_primary_handshake(
        shared_ephemeral=prepared.shared_ephemeral,
        wrapped_key_bundle=wrapped_key_bundle,
        companion_identity_pub=companion_identity.pub_key,
        primary_identity_key_pair=primary_identity,
    )
    assert uint8_equal(adv_secret_primary, adv_secret_companion)


async def test_complete_primary_handshake_rejects_wrong_primary_identity() -> None:
    code = "WXYZ6789"
    companion_ephemeral = X25519.generate_key_pair()
    companion_identity = X25519.generate_key_pair()
    primary_identity = X25519.generate_key_pair()
    wrong_primary = X25519.generate_key_pair()

    wrapped_companion = _wrap_ephemeral_sync(code, companion_ephemeral.pub_key)
    prepared = await prepare_primary_hello(
        pairing_code=code, wrapped_companion_ephemeral_pub=wrapped_companion
    )

    bundle_salt = random_bytes(32)
    bundle_iv = random_bytes(12)
    bundle_key = hkdf(
        prepared.shared_ephemeral,
        bundle_salt,
        WA_PAIRING_KDF_INFO["LINK_CODE_BUNDLE"],
        32,
    )
    plaintext_bundle = concat_bytes(
        [
            companion_identity.pub_key,
            to_raw_pub_key(wrong_primary.pub_key),
            random_bytes(32),
        ]
    )
    encrypted = aes_gcm_encrypt(bundle_key, bundle_iv, plaintext_bundle)
    wrapped_key_bundle = concat_bytes([bundle_salt, bundle_iv, encrypted])

    with pytest.raises(ValueError, match="primary identity mismatch"):
        await complete_primary_handshake(
            shared_ephemeral=prepared.shared_ephemeral,
            wrapped_key_bundle=wrapped_key_bundle,
            companion_identity_pub=companion_identity.pub_key,
            primary_identity_key_pair=primary_identity,
        )
