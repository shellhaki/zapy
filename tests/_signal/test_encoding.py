"""Port of the address/registration/count sections of
``src/signal/__tests__/encoding.test.ts``.

The session and sender-key sections of that TS file belong to the session
and group encodings (sibling workers); they are covered by their own test
modules, not here.
"""

from __future__ import annotations

import pytest

from zapy._protocol.defaults import HOST_DOMAIN
from zapy._signal.encoding import decode_store_count, to_signal_address_parts
from zapy._signal.registration import (
    decode_signal_pre_key_row,
    decode_signal_registration_row,
    decode_signal_signed_pre_key_row,
)
from zapy._signal.types import SignalAddress


def _make_bytes(length: int, seed: int = 0) -> bytes:
    return bytes((seed + index) & 0xFF for index in range(length))


def test_signal_helpers_map_addresses_and_registration_rows() -> None:
    address = SignalAddress(user="5511999999999", device=0)
    parts = to_signal_address_parts(address)
    assert parts.user == "5511999999999"
    assert parts.server == HOST_DOMAIN
    assert parts.device == 0

    explicit = SignalAddress(user="5511999999999", device=3, server="s.whatsapp.net")
    assert to_signal_address_parts(explicit).server == "s.whatsapp.net"

    registration = decode_signal_registration_row(
        {
            "registration_id": 77,
            "identity_pub_key": _make_bytes(32, 1),
            "identity_priv_key": _make_bytes(32, 2),
        }
    )
    assert registration.registration_id == 77
    assert len(registration.identity_key_pair.pub_key) == 32

    pre_key = decode_signal_pre_key_row(
        {
            "key_id": 9,
            "pub_key": _make_bytes(32, 5),
            "priv_key": _make_bytes(32, 6),
            "uploaded": 1,
        }
    )
    assert pre_key.key_id == 9
    assert pre_key.uploaded is True

    signed_pre_key = decode_signal_signed_pre_key_row(
        {
            "key_id": 10,
            "pub_key": _make_bytes(32, 7),
            "priv_key": _make_bytes(32, 8),
            "signature": _make_bytes(64, 9),
            "uploaded": 0,
        }
    )
    assert signed_pre_key.key_id == 10
    assert len(signed_pre_key.signature) == 64
    assert signed_pre_key.uploaded is False


def test_signal_helpers_decode_count_rows_safely() -> None:
    assert decode_store_count(None, "count.field") == 0
    assert decode_store_count({"count": 12}, "count.field") == 12


def test_signal_helpers_reject_invalid_row_values() -> None:
    with pytest.raises(
        ValueError, match="invalid number value for signal_prekey.key_id"
    ):
        decode_signal_pre_key_row(
            {
                "key_id": "9",
                "pub_key": _make_bytes(32),
                "priv_key": _make_bytes(32),
            }
        )
    with pytest.raises(
        ValueError, match="invalid bytes value for signal_prekey.pub_key"
    ):
        decode_signal_pre_key_row(
            {"key_id": 9, "pub_key": "nope", "priv_key": _make_bytes(32)}
        )
    with pytest.raises(
        ValueError, match="invalid bytes value for signal_signed_prekey.signature"
    ):
        decode_signal_signed_pre_key_row(
            {
                "key_id": 10,
                "pub_key": _make_bytes(32),
                "priv_key": _make_bytes(32),
                "signature": None,
            }
        )
    with pytest.raises(
        ValueError,
        match=r"invalid bytes value for signal_registration.identity_priv_key",
    ):
        decode_signal_registration_row(
            {
                "registration_id": 77,
                "identity_pub_key": bytearray(32),
                "identity_priv_key": 42,
            }
        )
    # ``bool`` is not a number, mirroring TS ``typeof`` rejection.
    with pytest.raises(ValueError, match="invalid number value for count.field"):
        decode_store_count({"count": True}, "count.field")


def test_signal_helpers_default_missing_uploaded_to_false() -> None:
    pre_key = decode_signal_pre_key_row(
        {
            "key_id": 9,
            "pub_key": _make_bytes(32),
            "priv_key": _make_bytes(32),
        }
    )
    assert pre_key.uploaded is False
