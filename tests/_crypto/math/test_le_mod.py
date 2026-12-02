"""Port of ``src/crypto/math/__tests__/math.test.ts`` (le/mod parts)."""

from __future__ import annotations

from typing import Any

from zapy._crypto.math.constants import FIELD_P, GROUP_L
from zapy._crypto.math.le import big_int_to_bytes_le, bytes_to_big_int_le
from zapy._crypto.math.mod import mod, mod_group
from zapy._util.bytes import bytes_to_hex, hex_to_bytes


def test_little_endian_bigint_round_trip() -> None:
    value = 0x01020304
    data = big_int_to_bytes_le(value, 8)
    assert len(data) == 8
    assert bytes_to_big_int_le(data) == value


def test_little_endian_vector(crypto_vectors: dict[str, Any]) -> None:
    section = crypto_vectors["le_mod"]
    encoded = bytes_to_hex(big_int_to_bytes_le(0x01020304, 8))
    assert encoded == section["le_01020304"]
    decoded = bytes_to_big_int_le(hex_to_bytes(section["le_01020304"]))
    assert format(decoded, "x") == section["le_back"]


def test_mod_handles_negative_inputs() -> None:
    assert mod(-1) == FIELD_P - 1
    assert mod_group(GROUP_L + 2) == 2


def test_mod_vectors(crypto_vectors: dict[str, Any]) -> None:
    section = crypto_vectors["le_mod"]
    assert format(mod(-1), "x") == section["mod_neg1"]
    assert format(mod_group(GROUP_L + 2), "x") == section["mod_group_plus2"]
    assert format(FIELD_P, "x") == section["field_p"]
    assert format(GROUP_L, "x") == section["group_l"]
