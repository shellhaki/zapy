"""XEdDSA vectors and round-trips (extends the TS suites, which cover it indirectly)."""

from __future__ import annotations

from typing import Any

from zapy._crypto.core.xeddsa import xeddsa_sign, xeddsa_verify
from zapy._util.bytes import bytes_to_hex, hex_to_bytes


def test_xeddsa_recorded_transcript_verifies(crypto_vectors: dict[str, Any]) -> None:
    section = crypto_vectors["xeddsa"]
    pub = hex_to_bytes(section["pub"])
    msg = hex_to_bytes(section["msg"])
    sig = hex_to_bytes(section["sig"])
    assert xeddsa_verify(pub, msg, sig) is True
    assert len(sig) == 64


def test_xeddsa_sign_round_trip(crypto_vectors: dict[str, Any]) -> None:
    section = crypto_vectors["xeddsa"]
    priv = hex_to_bytes(section["priv"])
    pub = hex_to_bytes(section["pub"])
    msg = hex_to_bytes(section["msg"])
    fresh = xeddsa_sign(priv, msg)
    assert len(fresh) == 64
    assert xeddsa_verify(pub, msg, fresh) is True


def test_xeddsa_rejections_match_ts(crypto_vectors: dict[str, Any]) -> None:
    section = crypto_vectors["xeddsa"]
    pub = hex_to_bytes(section["pub"])
    sig = hex_to_bytes(section["sig"])
    assert section["verify_tampered"] is False
    assert section["verify_short"] is False
    assert section["verify_badbits"] is False
    assert section["verify_wrongmsg"] is False
    tampered = bytearray(sig)
    tampered[0] ^= 1
    assert xeddsa_verify(pub, hex_to_bytes(section["msg"]), bytes(tampered)) is False
    assert xeddsa_verify(pub, hex_to_bytes(section["msg"]), sig[:63]) is False
    bad_bits = bytearray(sig)
    bad_bits[63] |= 0x60
    assert xeddsa_verify(pub, hex_to_bytes(section["msg"]), bytes(bad_bits)) is False
    assert xeddsa_verify(pub, bytes([9]), sig) is False


def test_xeddsa_signature_bytes_vary() -> None:
    priv = bytes([1]) * 32
    from zapy._crypto.curves.x25519 import X25519

    pub = X25519.key_pair_from_private_key(priv).pub_key
    first = xeddsa_sign(priv, b"msg")
    assert xeddsa_verify(pub, b"msg", first) is True
    assert bytes_to_hex(first) != bytes_to_hex(xeddsa_sign(priv, b"other"))
