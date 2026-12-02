"""Registration helpers (mirrors ``src/signal/registration/``).

Re-exports key generation, bootstrap, and row decoders. Every name the old
flat ``zapy/_signal/registration.py`` exposed is available here, so existing
``from zapy._signal.registration import ...`` imports keep working.
"""

from __future__ import annotations

from zapy._signal.registration.keygen import (
    generate_pre_key_pair,
    generate_registration_id,
    generate_registration_info,
    generate_signed_pre_key,
)
from zapy._signal.registration.reg_encoding import (
    SignalMetaRow,
    SignalPreKeyRow,
    SignalRegistrationRow,
    SignalSignedPreKeyRow,
    decode_signal_pre_key_row,
    decode_signal_registration_row,
    decode_signal_signed_pre_key_row,
)
from zapy._signal.registration.reg_utils import (
    RegistrationBundle,
    create_and_store_initial_keys,
)

__all__ = [
    "RegistrationBundle",
    "SignalMetaRow",
    "SignalPreKeyRow",
    "SignalRegistrationRow",
    "SignalSignedPreKeyRow",
    "create_and_store_initial_keys",
    "decode_signal_pre_key_row",
    "decode_signal_registration_row",
    "decode_signal_signed_pre_key_row",
    "generate_pre_key_pair",
    "generate_registration_id",
    "generate_registration_info",
    "generate_signed_pre_key",
]
