"""Port of the pairing-crypto parts of ``pairing.test.ts``."""

from __future__ import annotations

import pytest

from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import (
    aes_ctr_decrypt,
    aes_ctr_encrypt,
    aes_gcm_decrypt,
    pbkdf2_sha256,
)
from zapy._crypto.core.random import random_bytes
from zapy._crypto.curves.x25519 import X25519
from zapy._protocol.auth import WA_PAIRING_KDF_INFO
from zapy._util.bytes import concat_bytes
from zapy._auth.pairing.pairing_code_crypto import (
    PBKDF2_ITERATIONS,
    complete_companion_finish,
    create_companion_hello,
    encode_bytes_to_crockford,
    normalize_custom_pairing_code,
)


def test_crockford_encoding_matches_reference_vectors() -> None:
    assert encode_bytes_to_crockford(bytes([0]) * 5) == "11111111"
    assert len(encode_bytes_to_crockford(bytes([9]) * 5)) == 8
    assert normalize_custom_pairing_code("abcd-efgh") == "ABCDEFGH"
    with pytest.raises(ValueError, match="must be 8 characters"):
        normalize_custom_pairing_code("ABC")
    with pytest.raises(ValueError, match="invalid character"):
        normalize_custom_pairing_code("ABCDEFG!")


def test_companion_hello_produces_valid_pairing_material() -> None:
    pairing_code, key_pair, wrapped = create_companion_hello()
    assert isinstance(pairing_code, str)
    assert len(pairing_code) == 8
    assert len(key_pair.pub_key) == 32
    assert len(wrapped) > 48

    salt, counter, encrypted = wrapped[:32], wrapped[32:48], wrapped[48:]
    cipher_key = pbkdf2_sha256(
        pairing_code.encode("utf-8"), salt, PBKDF2_ITERATIONS, 32
    )
    assert aes_ctr_decrypt(cipher_key, counter, encrypted) == key_pair.pub_key
    assert PBKDF2_ITERATIONS > 0


def test_companion_finish_rejects_short_wrapped_primary() -> None:
    pair = X25519.generate_key_pair()
    with pytest.raises(ValueError, match="invalid wrapped primary payload"):
        complete_companion_finish(
            pairing_code="ABCDEFGH",
            wrapped_primary_ephemeral_pub=bytes(10),
            primary_identity_pub=bytes(32),
            companion_ephemeral_priv_key=pair.priv_key,
            registration_identity_key_pair=pair,
        )


def test_companion_finish_bundle_decrypts_to_expected_plaintext() -> None:
    companion = X25519.generate_key_pair()
    primary_ephemeral = X25519.generate_key_pair()
    primary_identity = X25519.generate_key_pair()
    registration = X25519.generate_key_pair()
    pairing_code = "ABCDEFGH"

    salt = random_bytes(32)
    counter = random_bytes(16)
    cipher_key = pbkdf2_sha256(
        pairing_code.encode("utf-8"), salt, PBKDF2_ITERATIONS, 32
    )
    wrapped_primary = concat_bytes(
        [salt, counter, aes_ctr_encrypt(cipher_key, counter, primary_ephemeral.pub_key)]
    )

    wrapped_bundle, companion_pub, adv_secret = complete_companion_finish(
        pairing_code=pairing_code,
        wrapped_primary_ephemeral_pub=wrapped_primary,
        primary_identity_pub=primary_identity.pub_key,
        companion_ephemeral_priv_key=companion.priv_key,
        registration_identity_key_pair=registration,
    )

    assert companion_pub == registration.pub_key
    assert len(adv_secret) == 32

    bundle_salt, bundle_iv, encrypted_bundle = (
        wrapped_bundle[:32],
        wrapped_bundle[32:44],
        wrapped_bundle[44:],
    )
    shared_ephemeral = X25519.scalar_mult(companion.priv_key, primary_ephemeral.pub_key)
    bundle_key = hkdf(
        shared_ephemeral, bundle_salt, WA_PAIRING_KDF_INFO["LINK_CODE_BUNDLE"], 32
    )
    plaintext = aes_gcm_decrypt(bundle_key, bundle_iv, encrypted_bundle)
    assert plaintext[:32] == registration.pub_key
    assert plaintext[32:64] == primary_identity.pub_key
    bundle_secret = plaintext[64:]

    shared_identity = X25519.scalar_mult(
        registration.priv_key, primary_identity.pub_key
    )
    expected_adv = hkdf(
        concat_bytes([shared_ephemeral, shared_identity, bundle_secret]),
        None,
        WA_PAIRING_KDF_INFO["ADV_SECRET"],
        32,
    )
    assert adv_secret == expected_adv
