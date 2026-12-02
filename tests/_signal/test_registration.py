"""Port of ``src/signal/registration/__tests__/registration.test.ts``.

Key generation is synchronous in ``zapy`` (the TS ``async`` is only a
backend artifact), so the tests call the generators directly.
"""

from __future__ import annotations

from zapy._crypto.core.keys import to_serialized_pub_key
from zapy._crypto.core.xeddsa import xeddsa_verify
from zapy._signal.registration import (
    create_and_store_initial_keys,
    generate_pre_key_pair,
    generate_registration_id,
    generate_registration_info,
    generate_signed_pre_key,
)
from zapy._store.memory.pre_key import WaPreKeyMemoryStore
from zapy._store.memory.signal import WaSignalMemoryStore


def test_registration_id_stays_within_signal_range() -> None:
    for _ in range(32):
        registration_id = generate_registration_id()
        assert 1 <= registration_id <= 16_380


def test_keygen_creates_prekeys_and_signed_prekeys_with_valid_signatures() -> None:
    registration = generate_registration_info()
    assert 1 <= registration.registration_id <= 16_380
    assert len(registration.identity_key_pair.pub_key) == 32
    assert len(registration.identity_key_pair.priv_key) == 32

    pre_key = generate_pre_key_pair(99)
    assert pre_key.key_id == 99
    assert pre_key.uploaded is False
    assert len(pre_key.key_pair.pub_key) == 32

    signed_pre_key = generate_signed_pre_key(5, registration.identity_key_pair.priv_key)
    signed_pre_key_pub = to_serialized_pub_key(signed_pre_key.key_pair.pub_key)
    assert signed_pre_key.key_id == 5
    assert signed_pre_key.uploaded is False
    assert len(signed_pre_key.signature) == 64
    assert (
        xeddsa_verify(
            registration.identity_key_pair.pub_key,
            signed_pre_key_pub,
            signed_pre_key.signature,
        )
        is True
    )


async def test_create_and_store_initial_keys_persists_all_records() -> None:
    store = WaSignalMemoryStore()
    pre_key_store = WaPreKeyMemoryStore()

    created = await create_and_store_initial_keys(store, pre_key_store)
    assert created["firstPreKey"].key_id == 1
    assert created["signedPreKey"].key_id == 1

    persisted_registration = await store.get_registration_info()
    persisted_signed_pre_key = await store.get_signed_pre_key()
    persisted_pre_key = await pre_key_store.get_pre_key_by_id(1)

    assert persisted_registration is not None
    assert persisted_signed_pre_key is not None
    assert persisted_pre_key is not None
    assert (
        persisted_registration.registration_id
        == created["registrationInfo"].registration_id
    )
    assert persisted_signed_pre_key.key_id == created["signedPreKey"].key_id
    assert persisted_pre_key.key_id == created["firstPreKey"].key_id
