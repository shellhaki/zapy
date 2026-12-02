"""Decoders for stored signal-registration SQL rows.

Mirrors ``src/signal/registration/encoding.ts``. ``uploaded`` narrows to
``bool`` (``NULL`` reads as ``False``) because the shared
:class:`PreKeyRecord` / :class:`SignedPreKeyRecord` contracts use ``bool``,
not ``Optional``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from zapy._crypto.curves.types import SignalKeyPair
from zapy._signal.encoding import _as_bytes, _as_number, _to_bool_or_undef
from zapy._signal.types import PreKeyRecord, RegistrationInfo, SignedPreKeyRecord

# SQL rows (mirrors ``SignalRegistrationRow`` and friends).
SignalRegistrationRow = Mapping[str, Any]
SignalPreKeyRow = Mapping[str, Any]
SignalSignedPreKeyRow = Mapping[str, Any]
SignalMetaRow = Mapping[str, Any]


def decode_signal_registration_row(row: SignalRegistrationRow) -> RegistrationInfo:
    """Decode a ``signal_registration`` SQL row into registration info."""
    return RegistrationInfo(
        registration_id=_as_number(
            row["registration_id"], "signal_registration.registration_id"
        ),
        identity_key_pair=SignalKeyPair(
            pub_key=_as_bytes(
                row["identity_pub_key"], "signal_registration.identity_pub_key"
            ),
            priv_key=_as_bytes(
                row["identity_priv_key"], "signal_registration.identity_priv_key"
            ),
        ),
    )


def decode_signal_pre_key_row(row: SignalPreKeyRow) -> PreKeyRecord:
    """Decode a one-time prekey SQL row into a record."""
    return PreKeyRecord(
        key_id=_as_number(row["key_id"], "signal_prekey.key_id"),
        key_pair=SignalKeyPair(
            pub_key=_as_bytes(row["pub_key"], "signal_prekey.pub_key"),
            priv_key=_as_bytes(row["priv_key"], "signal_prekey.priv_key"),
        ),
        uploaded=_to_bool_or_undef(row.get("uploaded")) or False,
    )


def decode_signal_signed_pre_key_row(
    row: SignalSignedPreKeyRow,
) -> SignedPreKeyRecord:
    """Decode a signed-prekey SQL row into a record."""
    return SignedPreKeyRecord(
        key_id=_as_number(row["key_id"], "signal_signed_prekey.key_id"),
        key_pair=SignalKeyPair(
            pub_key=_as_bytes(row["pub_key"], "signal_signed_prekey.pub_key"),
            priv_key=_as_bytes(row["priv_key"], "signal_signed_prekey.priv_key"),
        ),
        signature=_as_bytes(row["signature"], "signal_signed_prekey.signature"),
        uploaded=_to_bool_or_undef(row.get("uploaded")) or False,
    )
