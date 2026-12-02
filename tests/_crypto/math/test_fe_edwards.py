"""Port of ``src/crypto/math/__tests__/math.test.ts`` (fe + edwards parts)."""

from __future__ import annotations

from typing import Any

from zapy._crypto.math.constants import FIELD_P
from zapy._crypto.math.edwards import encode_extended_point, scalar_mult_base
from zapy._crypto.math.fe import (
    fe,
    fe_add,
    fe_from_big_int,
    fe_from_bytes,
    fe_inv,
    fe_mul,
    fe_neg,
    fe_sqr,
    fe_sub,
    fe_to_big_int,
)
from zapy._util.bytes import bytes_to_hex, hex_to_bytes

_P = FIELD_P
_VALUES = [
    0,
    1,
    19,
    _P - 1,
    _P - 19,
    0x123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF % _P,
    0xDEADBEEFCAFEBABE0000000000000001DEADBEEFCAFEBABE0000000000000001 % _P,
]


def _h(value: int) -> str:
    return format(value, "064x")


def test_fe_matches_bigint_reference() -> None:
    for a in _VALUES:
        for b in _VALUES:
            out = fe()
            fe_mul(out, fe_from_big_int(a), fe_from_big_int(b))
            assert fe_to_big_int(out) == (a * b) % _P

            fe_add(out, fe_from_big_int(a), fe_from_big_int(b))
            assert fe_to_big_int(out) == (a + b) % _P

            fe_sub(out, fe_from_big_int(a), fe_from_big_int(b))
            assert fe_to_big_int(out) == (a - b) % _P

        out = fe()
        fe_sqr(out, fe_from_big_int(a))
        assert fe_to_big_int(out) == (a * a) % _P

        fe_neg(out, fe_from_big_int(a))
        expected_neg = 0 if a == 0 else _P - a
        assert fe_to_big_int(out) == expected_neg

        if a != 0:
            fe_inv(out, fe_from_big_int(a))
            assert (a * fe_to_big_int(out)) % _P == 1


def test_fe_matches_ts_vectors(crypto_vectors: dict[str, Any]) -> None:
    ops = crypto_vectors["fe"]["ops"]
    for a in _VALUES:
        for b in _VALUES:
            out = fe()
            fe_mul(out, fe_from_big_int(a), fe_from_big_int(b))
            assert format(fe_to_big_int(out), "064x") == ops[f"mul_{_h(a)}_{_h(b)}"]
            fe_add(out, fe_from_big_int(a), fe_from_big_int(b))
            assert format(fe_to_big_int(out), "064x") == ops[f"add_{_h(a)}_{_h(b)}"]
            fe_sub(out, fe_from_big_int(a), fe_from_big_int(b))
            assert format(fe_to_big_int(out), "064x") == ops[f"sub_{_h(a)}_{_h(b)}"]
        out = fe()
        fe_sqr(out, fe_from_big_int(a))
        assert format(fe_to_big_int(out), "064x") == ops[f"sqr_{_h(a)}"]
        fe_neg(out, fe_from_big_int(a))
        assert format(fe_to_big_int(out), "064x") == ops[f"neg_{_h(a)}"]
        if a != 0:
            fe_inv(out, fe_from_big_int(a))
            assert format(fe_to_big_int(out), "064x") == ops[f"inv_{_h(a)}"]


def test_fe_round_trip() -> None:
    for value in [0, 1, _P - 1, (1 << 128) - 1, (1 << 255) - 20]:
        assert fe_to_big_int(fe_from_big_int(value)) == value


def test_fe_from_bytes_vectors(crypto_vectors: dict[str, Any]) -> None:
    section = crypto_vectors["fe"]["from_bytes"]
    for raw_hex, expected in section.items():
        element = fe()
        fe_from_bytes(element, hex_to_bytes(raw_hex))
        assert format(fe_to_big_int(element), "064x") == expected


def test_fe_aliasing() -> None:
    a = _VALUES[5]
    b = _VALUES[6]
    first = fe_from_big_int(a)
    fe_mul(first, first, fe_from_big_int(b))
    assert fe_to_big_int(first) == (a * b) % _P

    second = fe_from_big_int(a)
    fe_mul(second, fe_from_big_int(b), second)
    assert fe_to_big_int(second) == (a * b) % _P

    third = fe_from_big_int(a)
    fe_add(third, third, third)
    assert fe_to_big_int(third) == (a + a) % _P

    fourth = fe_from_big_int(a)
    fe_sub(fourth, fourth, fourth)
    assert fe_to_big_int(fourth) == 0

    fifth = fe_from_big_int(a)
    fe_neg(fifth, fifth)
    assert fe_to_big_int(fifth) == _P - a

    sixth = fe_from_big_int(a)
    fe_sqr(sixth, sixth)
    assert fe_to_big_int(sixth) == (a * a) % _P


def test_fe_aliasing_vectors(crypto_vectors: dict[str, Any]) -> None:
    alias = crypto_vectors["fe"]["alias"]
    a = _VALUES[5]
    b = _VALUES[6]
    first = fe_from_big_int(a)
    fe_mul(first, first, fe_from_big_int(b))
    assert format(fe_to_big_int(first), "064x") == alias["mul_aab"]
    second = fe_from_big_int(a)
    fe_mul(second, fe_from_big_int(b), second)
    assert format(fe_to_big_int(second), "064x") == alias["mul_aba"]
    third = fe_from_big_int(a)
    fe_add(third, third, third)
    assert format(fe_to_big_int(third), "064x") == alias["add_ccc"]
    fourth = fe_from_big_int(a)
    fe_sub(fourth, fourth, fourth)
    assert format(fe_to_big_int(fourth), "064x") == alias["sub_ccc"]
    fifth = fe_from_big_int(a)
    fe_neg(fifth, fifth)
    assert format(fe_to_big_int(fifth), "064x") == alias["neg_aa"]
    sixth = fe_from_big_int(a)
    fe_sqr(sixth, sixth)
    assert format(fe_to_big_int(sixth), "064x") == alias["sqr_aa"]


def test_edwards_encodings(crypto_vectors: dict[str, Any]) -> None:
    section = crypto_vectors["edwards"]
    encoded_123 = encode_extended_point(scalar_mult_base(123))
    encoded_456 = encode_extended_point(scalar_mult_base(456))
    assert len(encoded_123) == 32
    assert any(byte != 0 for byte in encoded_123)
    assert bytes_to_hex(encoded_123) == section["enc_123"]
    assert bytes_to_hex(encoded_456) == section["enc_456"]
    assert encoded_123 != encoded_456
    again = encode_extended_point(scalar_mult_base(123))
    assert again == encoded_123
    assert bytes_to_hex(encode_extended_point(scalar_mult_base(0))) == section["enc_0"]
