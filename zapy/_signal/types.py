"""Registration and pre-key record shapes (mirrors ``src/signal/types.ts``)."""

from __future__ import annotations

from dataclasses import dataclass

from zapy._crypto.curves.types import SignalKeyPair


@dataclass(frozen=True, slots=True)
class RegistrationInfo:
    """Identity key pair plus registration id used by the handshake payload."""

    registration_id: int
    identity_key_pair: SignalKeyPair


@dataclass(frozen=True, slots=True)
class SignedPreKeyRecord:
    """Signed pre-key used by the registration payload."""

    key_id: int
    key_pair: SignalKeyPair
    signature: bytes
    uploaded: bool = False


@dataclass(frozen=True, slots=True)
class PreKeyRecord:
    """One-time pre-key record."""

    key_id: int
    key_pair: SignalKeyPair
    uploaded: bool = False
