"""Fresh-identity bootstrap (mirrors ``src/signal/registration/utils.ts``).

Writes stay ordered (registration, signed prekey, first prekey) so a
partial commit can never split bootstrap state.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, TypedDict

from zapy._signal.registration.keygen import (
    generate_pre_key_pair,
    generate_registration_info,
    generate_signed_pre_key,
)
from zapy._signal.types import PreKeyRecord, RegistrationInfo, SignedPreKeyRecord

if TYPE_CHECKING:  # Imported here to avoid a store/auth cycle at runtime.
    from zapy._store.contracts import WaPreKeyStore, WaSignalStore


class RegistrationBundle(TypedDict):
    """The three records minted for a fresh identity (mirrors the TS shape)."""

    registrationInfo: RegistrationInfo
    signedPreKey: SignedPreKeyRecord
    firstPreKey: PreKeyRecord


async def create_and_store_initial_keys(
    signal_store: WaSignalStore, pre_key_store: WaPreKeyStore
) -> RegistrationBundle:
    """Bootstrap a fresh Signal identity and persist it in order (no split state)."""
    registration_info = generate_registration_info()
    first_pre_key = generate_pre_key_pair(1)
    signed_pre_key = generate_signed_pre_key(
        1, registration_info.identity_key_pair.priv_key
    )

    # Keep writes ordered so partial commit failures don't leave split
    # registration bootstrap state.
    await signal_store.set_registration_info(registration_info)
    await signal_store.set_signed_pre_key(signed_pre_key)
    # putPreKey (idempotent), not getOrGenSinglePreKey: a fixed-keyId generator
    # collides with a stale keyId 1 and would spin forever inside getOrGen*.
    await pre_key_store.put_pre_key(first_pre_key)

    return RegistrationBundle(
        registrationInfo=registration_info,
        signedPreKey=signed_pre_key,
        firstPreKey=first_pre_key,
    )
