"""ADV identity attestation helpers (mirrors ``src/signal/attestation/``).

Pure XEdDSA/HMAC-SHA256 over protocol-defined prefixes; synchronous.
"""

from __future__ import annotations

from zapy._crypto.core.keys import to_raw_pub_key
from zapy._crypto.core.primitives import hmac_sha256_sign
from zapy._crypto.core.xeddsa import xeddsa_sign, xeddsa_verify
from zapy._crypto.curves.types import SignalKeyPair
from zapy._util.bytes import concat_bytes

ADV_PREFIX_ACCOUNT_SIGNATURE = bytes([6, 0])
ADV_PREFIX_DEVICE_SIGNATURE = bytes([6, 1])
ADV_PREFIX_ACCOUNT_KEY_INDEX = bytes([6, 2])
ADV_PREFIX_HOSTED_ACCOUNT_SIGNATURE = bytes([6, 5])
ADV_PREFIX_HOSTED_DEVICE_SIGNATURE = bytes([6, 6])
ADV_PREFIX_HOSTED_ACCOUNT_KEY_INDEX = bytes([6, 7])


def _account_prefix(is_hosted: bool) -> bytes:
    if is_hosted:
        return ADV_PREFIX_HOSTED_ACCOUNT_SIGNATURE
    return ADV_PREFIX_ACCOUNT_SIGNATURE


def _device_prefix(is_hosted: bool) -> bytes:
    if is_hosted:
        return ADV_PREFIX_HOSTED_DEVICE_SIGNATURE
    return ADV_PREFIX_DEVICE_SIGNATURE


def _key_index_prefix(is_hosted: bool) -> bytes:
    if is_hosted:
        return ADV_PREFIX_HOSTED_ACCOUNT_KEY_INDEX
    return ADV_PREFIX_ACCOUNT_KEY_INDEX


def verify_device_identity_account_signature(
    details: bytes | bytearray,
    account_signature: bytes | bytearray,
    identity_public_key: bytes | bytearray,
    account_signature_key: bytes | bytearray,
    is_hosted: bool = False,
) -> bool:
    """Verify the primary's account-key signature over a device identity."""
    message = concat_bytes(
        [_account_prefix(is_hosted), bytes(details), bytes(identity_public_key)]
    )
    return xeddsa_verify(
        to_raw_pub_key(bytes(account_signature_key)), message, bytes(account_signature)
    )


def generate_device_signature(
    details: bytes | bytearray,
    identity_key_pair: SignalKeyPair,
    account_signature_key: bytes | bytearray,
    is_hosted: bool = False,
) -> bytes:
    """Companion-side signature proving possession of the identity private key."""
    message = concat_bytes(
        [
            _device_prefix(is_hosted),
            bytes(details),
            bytes(identity_key_pair.pub_key),
            bytes(account_signature_key),
        ]
    )
    return xeddsa_sign(bytes(identity_key_pair.priv_key), message)


def compute_adv_identity_hmac(
    secret_key: bytes | bytearray, details: bytes | bytearray
) -> bytes:
    """HMAC-SHA256 binding a signed identity to the pairing secret."""
    return hmac_sha256_sign(bytes(secret_key), bytes(details))


def generate_device_identity_account_signature(
    details: bytes | bytearray,
    companion_identity_public_key: bytes | bytearray,
    account_identity_key_pair: SignalKeyPair,
    is_hosted: bool = False,
) -> bytes:
    """Primary-side signature authorizing a companion device identity."""
    message = concat_bytes(
        [
            _account_prefix(is_hosted),
            bytes(details),
            bytes(companion_identity_public_key),
        ]
    )
    return xeddsa_sign(bytes(account_identity_key_pair.priv_key), message)


def verify_device_signature(
    details: bytes | bytearray,
    device_signature: bytes | bytearray,
    companion_identity_public_key: bytes | bytearray,
    account_signature_key: bytes | bytearray,
    is_hosted: bool = False,
) -> bool:
    """Primary-side check of the companion's device signature."""
    message = concat_bytes(
        [
            _device_prefix(is_hosted),
            bytes(details),
            bytes(companion_identity_public_key),
            bytes(account_signature_key),
        ]
    )
    return xeddsa_verify(
        to_raw_pub_key(bytes(companion_identity_public_key)),
        message,
        bytes(device_signature),
    )


def sign_key_index_list(
    key_index_list_details: bytes | bytearray,
    account_identity_key_pair: SignalKeyPair,
    is_hosted: bool = False,
) -> bytes:
    """Sign an ``ADVKeyIndexList`` details blob with the account identity key."""
    message = concat_bytes(
        [_key_index_prefix(is_hosted), bytes(key_index_list_details)]
    )
    return xeddsa_sign(bytes(account_identity_key_pair.priv_key), message)


def verify_key_index_list_signature(
    key_index_list_details: bytes | bytearray,
    account_signature: bytes | bytearray,
    account_signature_key: bytes | bytearray,
    is_hosted: bool = False,
) -> bool:
    """Verify a key-index-list account signature."""
    message = concat_bytes(
        [_key_index_prefix(is_hosted), bytes(key_index_list_details)]
    )
    return xeddsa_verify(
        to_raw_pub_key(bytes(account_signature_key)), message, bytes(account_signature)
    )
