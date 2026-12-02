"""Signal bootstrap key generation (mirrors ``src/signal/registration/``).

Only the registration-time pieces live here; the ratchet/sessions/sender
keys land with layer 7. Synchronous: key generation is fast, no thread pool.
"""

from __future__ import annotations

from zapy._crypto.core.keys import to_serialized_pub_key
from zapy._crypto.core.random import random_int
from zapy._crypto.core.xeddsa import xeddsa_sign
from zapy._crypto.curves.x25519 import X25519
from zapy._signal.types import PreKeyRecord, RegistrationInfo, SignedPreKeyRecord
from zapy._store.contracts import WaPreKeyStore, WaSignalStore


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


async def create_and_store_initial_keys(
    signal_store: WaSignalStore, pre_key_store: WaPreKeyStore
) -> dict[str, object]:
    """Bootstrap a fresh Signal identity and persist it in order (no split state)."""
    registration_info = generate_registration_info()
    first_pre_key = generate_pre_key_pair(1)
    signed_pre_key = generate_signed_pre_key(
        1, registration_info.identity_key_pair.priv_key
    )

    await signal_store.set_registration_info(registration_info)
    await signal_store.set_signed_pre_key(signed_pre_key)
    # putPreKey (idempotent), not getOrGenSinglePreKey: a fixed-keyId generator
    # collides with a stale keyId 1 and would spin forever inside getOrGen*.
    await pre_key_store.put_pre_key(first_pre_key)

    return {
        "registrationInfo": registration_info,
        "signedPreKey": signed_pre_key,
        "firstPreKey": first_pre_key,
    }
