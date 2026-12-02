"""Per-device registration keygen (mirrors ``registration/keygen.ts``).

Synchronous: key generation is fast, no thread pool. The TS originals are
``async`` only for parity with its async crypto backend; the outputs are
identical.
"""

from __future__ import annotations

from zapy._crypto.core.keys import to_serialized_pub_key
from zapy._crypto.core.random import random_int
from zapy._crypto.core.xeddsa import xeddsa_sign
from zapy._crypto.curves.x25519 import X25519
from zapy._signal.types import PreKeyRecord, RegistrationInfo, SignedPreKeyRecord


def generate_registration_id() -> int:
    """Random registration id in ``[1, 16380]``."""
    return random_int(1, 16_381)


def generate_registration_info() -> RegistrationInfo:
    """Fresh identity keypair plus registration id."""
    return RegistrationInfo(
        registration_id=generate_registration_id(),
        identity_key_pair=X25519.generate_key_pair(),
    )


def generate_pre_key_pair(key_id: int) -> PreKeyRecord:
    """Fresh one-time pre-key record with ``key_id``."""
    return PreKeyRecord(
        key_id=key_id, key_pair=X25519.generate_key_pair(), uploaded=False
    )


def generate_signed_pre_key(
    key_id: int, signing_private_key: bytes
) -> SignedPreKeyRecord:
    """Signed pre-key: fresh keypair plus XEdDSA signature of its pubkey."""
    key_pair = X25519.generate_key_pair()
    serialized = to_serialized_pub_key(key_pair.pub_key)
    signature = xeddsa_sign(signing_private_key, serialized)
    return SignedPreKeyRecord(
        key_id=key_id, key_pair=key_pair, signature=signature, uploaded=False
    )
