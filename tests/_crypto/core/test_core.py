"""Port of ``src/crypto/core/__tests__/core.test.ts``."""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.exceptions import InvalidTag

from zapy._crypto.core import (
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    aes_cbc_encrypt_with_trailer,
    aes_ctr_decrypt,
    aes_ctr_encrypt,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    hkdf,
    hkdf_split,
    hmac_sha256_sign,
    hmac_sha512_sign,
    md5_bytes,
    pbkdf2_sha256,
    prepend_version,
    random_bytes,
    random_fill,
    random_int,
    read_versioned_content,
    sha1,
    sha256,
    sha512,
    to_raw_pub_key,
    write_nonce_counter,
    to_serialized_pub_key,
)
from zapy._util.bytes import (
    assert_byte_length,
    bytes_to_base64_urlsafe,
    bytes_to_hex,
    decode_base64_url,
    hex_to_bytes,
)


def test_hkdf_is_deterministic() -> None:
    ikm = bytes([1]) * 32
    salt = bytes([2]) * 32
    one = hkdf(ikm, salt, b"info", 32)
    two = hkdf(ikm, salt, b"info", 32)
    assert one == two
    assert len(one) == 32


def test_hkdf_vectors(crypto_vectors: dict[str, Any]) -> None:
    section = crypto_vectors["hkdf"]
    assert bytes_to_hex(hkdf(bytes([1]) * 32, bytes([2]) * 32, b"info", 32)) == (
        section["fixed32"]
    )
    left, right = hkdf_split(bytes([1]) * 32, bytes([2]) * 32, b"split-info")
    assert len(left) == 32
    assert len(right) == 32
    assert left != right
    assert bytes_to_hex(left) == section["split_left"]
    assert bytes_to_hex(right) == section["split_right"]
    null_a, null_b = hkdf_split(bytes([1, 2, 3]), None, bytes([4]))
    assert bytes_to_hex(null_a) == section["null_salt_a"]
    assert bytes_to_hex(null_b) == section["null_salt_b"]


def test_nonce_and_versioned_key_helpers(crypto_vectors: dict[str, Any]) -> None:
    nonce = bytearray(12)
    write_nonce_counter(nonce, 0x01020304)
    assert bytes(nonce) == bytes([0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4])
    assert bytes_to_hex(nonce) == crypto_vectors["nonce"]["counter_0x01020304"]
    with pytest.raises(ValueError, match="nonce counter overflow"):
        write_nonce_counter(bytearray(12), 0x1_0000_0000)
    thrown = crypto_vectors["errors"]
    assert thrown["nonce.overflow"] == "nonce counter overflow: exceeds uint32 range"
    assert thrown["nonce.short"] == "nonce buffer must be at least 12 bytes, got 8"

    raw = bytes([7]) * 32
    serialized = to_serialized_pub_key(raw)
    assert len(serialized) == 33
    assert to_raw_pub_key(serialized) == raw
    assert bytes_to_hex(serialized) == crypto_vectors["keys"]["serialized_fill7"]

    payload = bytes([8, 9, 10])
    wrapped = prepend_version(payload, 3)
    assert wrapped[0] == 0x33
    assert read_versioned_content(wrapped, 3, 0) == payload
    assert bytes_to_hex(wrapped) == crypto_vectors["keys"]["versioned"]
    with pytest.raises(ValueError, match="is empty"):
        read_versioned_content(b"", 3, 0)


def test_key_error_vectors(crypto_vectors: dict[str, Any]) -> None:
    thrown = crypto_vectors["errors"]
    assert thrown["keys.bad_prefix"] == "invalid serialized signal public key prefix"
    assert thrown["keys.bad_raw33"] == "invalid signal public key length 33"
    assert thrown["keys.bad_len"] == "invalid signal public key length 31"
    assert thrown["keys.empty"] == "signal versioned content is empty"
    assert thrown["keys.legacy"] == "legacy signal version"
    assert thrown["keys.unsupported"] == "unsupported signal version 5"
    assert thrown["keys.truncated"] == "invalid signal content length"
    bad = bytearray(33)
    bad[0] = 0x04
    with pytest.raises(ValueError, match="prefix"):
        to_serialized_pub_key(bad)
    with pytest.raises(ValueError, match="length 31"):
        to_raw_pub_key(bytes(31))


def test_primitives_round_trip(crypto_vectors: dict[str, Any]) -> None:
    key = bytes([4]) * 32
    nonce = bytes([5]) * 12
    plaintext = bytes([1, 2, 3, 4, 5])
    ciphertext = aes_gcm_encrypt(key, nonce, plaintext)
    assert aes_gcm_decrypt(key, nonce, ciphertext) == plaintext
    assert bytes_to_hex(ciphertext) == crypto_vectors["aes_gcm"]["ct"]
    assert bytes_to_hex(aes_gcm_encrypt(key, nonce, plaintext, bytes([9, 9]))) == (
        crypto_vectors["aes_gcm"]["ct_aad"]
    )
    assert bytes_to_hex(aes_gcm_encrypt(key, nonce, b"")) == (
        crypto_vectors["aes_gcm"]["ct_empty"]
    )
    with pytest.raises(InvalidTag):
        recorded = hex_to_bytes(crypto_vectors["aes_gcm"]["ct"])
        aes_gcm_decrypt(key, nonce, recorded[:-1] + b"\x00")

    hmac_key = bytes([6]) * 32
    first = hmac_sha256_sign(hmac_key, bytes([1, 2]))
    assert first == hmac_sha256_sign(hmac_key, bytes([1, 2]))

    assert len(sha256(bytes([7]))) == 32


def test_hash_vectors(crypto_vectors: dict[str, Any]) -> None:
    section = crypto_vectors["hashes"]
    assert bytes_to_hex(sha1(b"abc")) == section["sha1_abc"]
    assert bytes_to_hex(sha256(bytes([7]))) == section["sha256_07"]
    assert bytes_to_hex(sha256([b"ab", b"c"])) == section["sha256_chunks"]
    assert bytes_to_hex(sha512(b"abc")) == section["sha512_abc"]
    assert bytes_to_hex(md5_bytes("hello")) == section["md5_hello_str"]
    assert bytes_to_hex(md5_bytes(b"hello")) == section["md5_hello_bytes"]
    mac_key = bytes([6]) * 32
    assert bytes_to_hex(hmac_sha256_sign(mac_key, bytes([1, 2]))) == section["hmac256"]
    assert bytes_to_hex(hmac_sha512_sign(mac_key, bytes([1, 2]))) == section["hmac512"]
    iterated_once = bytes_to_hex(pbkdf2_sha256(b"password", b"salt", 1, 32))
    assert iterated_once == section["pbkdf2_iter1"]
    iterated = bytes_to_hex(pbkdf2_sha256(b"password", b"salt", 1000, 32))
    assert iterated == section["pbkdf2_iter1000"]


def test_aes_cbc_trailer_matrix(crypto_vectors: dict[str, Any]) -> None:
    key = bytes((i * 7 + 3) & 0xFF for i in range(32))
    iv = bytes((i * 11 + 5) & 0xFF for i in range(16))
    matrix = crypto_vectors["aes_cbc"]["matrix"]
    entries = {(e["length"], e["trailer"]): e["out"] for e in matrix}
    for length in (0, 1, 15, 16, 17, 1000):
        plaintext = bytes((i * 31) & 0xFF for i in range(length))
        expected = aes_cbc_encrypt(key, iv, plaintext)
        for trailer in (0, 1, 10):
            out = aes_cbc_encrypt_with_trailer(key, iv, plaintext, trailer)
            assert len(out) == len(expected) + trailer
            assert out[: len(expected)] == expected
            assert out[len(expected):] == bytes(trailer)
            assert bytes_to_hex(out) == entries[(length, trailer)]
            assert aes_cbc_decrypt(key, iv, out[: len(expected)]) == plaintext

    multi = bytes((i * 17) & 0xFF for i in range(262144 * 2 + 5))
    chunked = aes_cbc_encrypt_with_trailer(key, iv, multi, 10)
    assert chunked[: len(chunked) - 10] == aes_cbc_encrypt(key, iv, multi)

    for bad in (-1, 1.5, float("nan"), float("inf")):
        with pytest.raises(ValueError, match="invalid trailer length"):
            aes_cbc_encrypt_with_trailer(key, iv, bytes(32), bad)


def test_aes_ctr_round_trip(crypto_vectors: dict[str, Any]) -> None:
    key = bytes([9]) * 32
    ctr = bytes([3]) * 16
    pt = bytes([10, 20, 30, 40])
    ct = aes_ctr_encrypt(key, ctr, pt)
    assert bytes_to_hex(ct) == crypto_vectors["aes_ctr"]["ct"]
    assert aes_ctr_decrypt(key, ctr, ct) == pt


def test_encoding_and_random_helpers() -> None:
    raw = bytes([12]) * 32
    assert decode_base64_url(bytes_to_base64_urlsafe(raw), "field") == raw

    assert_byte_length(raw, 32, "x must be 32 bytes")
    with pytest.raises(ValueError, match="must be 32 bytes"):
        assert_byte_length(bytes(31), 32, "x must be 32 bytes")

    assert len(random_bytes(24)) == 24

    preallocated = bytearray(12)
    assert random_fill(preallocated) is preallocated
    assert len(preallocated) == 12

    partial = bytearray([7]) * 8
    random_fill(partial, 2, 4)
    assert partial[0:2] == bytes([7, 7])
    assert partial[6:8] == bytes([7, 7])

    assert 1 <= random_int(1, 3) < 3
