"""Port of ``src/signal/attestation/__tests__/adv-signature.test.ts``."""

from __future__ import annotations

import pytest

from zapy._crypto.core.keys import to_raw_pub_key, to_serialized_pub_key
from zapy._crypto.core.xeddsa import xeddsa_sign, xeddsa_verify
from zapy._crypto.curves.x25519 import X25519
from zapy._signal.attestation import (
    ADV_PREFIX_ACCOUNT_SIGNATURE,
    ADV_PREFIX_DEVICE_SIGNATURE,
    compute_adv_identity_hmac,
    generate_device_identity_account_signature,
    generate_device_signature,
    sign_key_index_list,
    verify_device_identity_account_signature,
    verify_device_signature,
    verify_key_index_list_signature,
)
from zapy._util.bytes import concat_bytes, uint8_equal


def _make_bytes(length: int, seed: int = 0) -> bytes:
    return bytes((seed + index) & 0xFF for index in range(length))


def test_xeddsa_sign_verify_round_trip_and_rejections() -> None:
    key_pair = X25519.generate_key_pair()
    message = _make_bytes(48, 3)

    signature = xeddsa_sign(key_pair.priv_key, message)
    assert len(signature) == 64
    assert xeddsa_verify(key_pair.pub_key, message, bytes(signature)) is True

    tampered = bytearray(signature)
    tampered[0] ^= 0x01
    assert xeddsa_verify(key_pair.pub_key, message, bytes(tampered)) is False
    assert xeddsa_verify(key_pair.pub_key, message, bytes(63)) is False

    with pytest.raises(ValueError, match="invalid curve25519 private key length 31"):
        xeddsa_sign(bytes(31), message)


def test_xeddsa_verify_accepts_serialized_pubkey() -> None:
    key_pair = X25519.generate_key_pair()
    message = _make_bytes(48, 3)
    signature = xeddsa_sign(key_pair.priv_key, message)
    serialized = to_serialized_pub_key(key_pair.pub_key)
    assert xeddsa_verify(to_raw_pub_key(serialized), message, signature) is True


def test_adv_account_and_device_signatures_verify() -> None:
    identity_key_pair = X25519.generate_key_pair()
    account_key_pair = X25519.generate_key_pair()
    details = _make_bytes(24, 9)
    identity_pub = to_serialized_pub_key(identity_key_pair.pub_key)
    account_pub = to_serialized_pub_key(account_key_pair.pub_key)

    account_message = concat_bytes(
        [ADV_PREFIX_ACCOUNT_SIGNATURE, details, identity_pub]
    )
    account_signature = xeddsa_sign(account_key_pair.priv_key, account_message)
    assert (
        verify_device_identity_account_signature(
            details, account_signature, identity_pub, account_pub
        )
        is True
    )
    assert (
        verify_device_identity_account_signature(
            details, account_signature, identity_pub, account_pub, True
        )
        is False
    )

    device_signature = generate_device_signature(
        details, identity_key_pair, account_pub
    )
    device_message = concat_bytes(
        [ADV_PREFIX_DEVICE_SIGNATURE, details, identity_key_pair.pub_key, account_pub]
    )
    assert xeddsa_verify(to_raw_pub_key(identity_pub), device_message, device_signature)


def test_adv_identity_hmac_is_deterministic() -> None:
    left = compute_adv_identity_hmac(_make_bytes(32, 1), _make_bytes(64, 11))
    right = compute_adv_identity_hmac(_make_bytes(32, 1), _make_bytes(64, 11))
    assert len(left) == len(right)
    assert uint8_equal(left, right) is True


def test_account_signature_generation_verifies() -> None:
    account_key_pair = X25519.generate_key_pair()
    companion_key_pair = X25519.generate_key_pair()
    details = _make_bytes(24, 5)
    companion_pub = to_serialized_pub_key(companion_key_pair.pub_key)
    account_pub = to_serialized_pub_key(account_key_pair.pub_key)

    account_signature = generate_device_identity_account_signature(
        details, companion_pub, account_key_pair
    )
    assert verify_device_identity_account_signature(
        details, account_signature, companion_pub, account_pub
    )
    assert not verify_device_identity_account_signature(
        details, account_signature, companion_pub, account_pub, True
    )


def test_device_signature_verifies_and_rejects_tampering() -> None:
    companion_key_pair = X25519.generate_key_pair()
    account_key_pair = X25519.generate_key_pair()
    account_pub = to_serialized_pub_key(account_key_pair.pub_key)
    details = _make_bytes(24, 7)

    device_signature = generate_device_signature(
        details, companion_key_pair, account_pub
    )
    assert verify_device_signature(
        details, device_signature, companion_key_pair.pub_key, account_pub
    )
    tampered = bytearray(device_signature)
    tampered[0] ^= 0x01
    assert not verify_device_signature(
        details, bytes(tampered), companion_key_pair.pub_key, account_pub
    )


def test_key_index_list_signature_round_trip() -> None:
    account_key_pair = X25519.generate_key_pair()
    account_pub = to_serialized_pub_key(account_key_pair.pub_key)
    list_details = _make_bytes(40, 13)

    signature = sign_key_index_list(list_details, account_key_pair)
    assert verify_key_index_list_signature(list_details, signature, account_pub)

    tampered = bytearray(list_details)
    tampered[0] ^= 0x01
    assert not verify_key_index_list_signature(bytes(tampered), signature, account_pub)
