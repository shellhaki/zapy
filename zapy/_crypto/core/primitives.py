"""Symmetric primitives over hashlib/hmac (sync) and ``cryptography`` (AES)."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Sequence

from cryptography.hazmat.primitives import padding as symmetric_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HashInput = bytes | bytearray | Sequence[bytes | bytearray]

_AES_GCM_TAG_LENGTH = 16
_AES_CBC_BLOCK_SIZE = 16
_MAX_SAFE_INTEGER = 2**53 - 1


def _as_trailer_length(value: object) -> int:
    if isinstance(value, bool):
        raise ValueError(f"invalid trailer length {value}")
    if isinstance(value, float):
        if (
            value != value
            or value in (float("inf"), float("-inf"))
            or not value.is_integer()
            or abs(value) > _MAX_SAFE_INTEGER
        ):
            raise ValueError(f"invalid trailer length {value}")
        return int(value)
    if not isinstance(value, int) or abs(value) > _MAX_SAFE_INTEGER or value < 0:
        raise ValueError(f"invalid trailer length {value}")
    return value


def _feed(data: HashInput) -> list[bytes]:
    if isinstance(data, (bytes, bytearray)):
        return [bytes(data)]
    return [bytes(chunk) for chunk in data]


def sha1(value: HashInput) -> bytes:
    """SHA-1 digest of one chunk or a chunk sequence."""
    digest = hashlib.sha1()
    for chunk in _feed(value):
        digest.update(chunk)
    return digest.digest()


def sha256(value: HashInput) -> bytes:
    """SHA-256 digest of one chunk or a chunk sequence."""
    digest = hashlib.sha256()
    for chunk in _feed(value):
        digest.update(chunk)
    return digest.digest()


def sha512(value: HashInput) -> bytes:
    """SHA-512 digest of one chunk or a chunk sequence."""
    digest = hashlib.sha512()
    for chunk in _feed(value):
        digest.update(chunk)
    return digest.digest()


def md5_bytes(data: str | HashInput) -> bytes:
    """MD5 digest of a string or chunk sequence."""
    digest = hashlib.md5()
    if isinstance(data, str):
        digest.update(data.encode("utf-8"))
    else:
        for chunk in _feed(data):
            digest.update(chunk)
    return digest.digest()


def aes_gcm_encrypt(
    key: bytes | bytearray,
    nonce: bytes | bytearray,
    plaintext: bytes | bytearray,
    aad: bytes | bytearray = b"",
) -> bytes:
    """AES-256-GCM encrypt with the 16-byte tag appended. Binds ``aad`` when given."""
    encryptor = Cipher(algorithms.AES(bytes(key)), modes.GCM(bytes(nonce))).encryptor()
    if aad:
        encryptor.authenticate_additional_data(bytes(aad))
    return encryptor.update(bytes(plaintext)) + encryptor.finalize() + encryptor.tag


def aes_gcm_decrypt(
    key: bytes | bytearray,
    nonce: bytes | bytearray,
    ciphertext: bytes | bytearray,
    aad: bytes | bytearray = b"",
) -> bytes:
    """AES-256-GCM decrypt (tag appended). Throws on auth failure."""
    raw = bytes(ciphertext)
    tag = raw[-_AES_GCM_TAG_LENGTH:]
    body = raw[:-_AES_GCM_TAG_LENGTH]
    algorithm = algorithms.AES(bytes(key))
    decryptor = Cipher(algorithm, modes.GCM(bytes(nonce), tag)).decryptor()
    if aad:
        decryptor.authenticate_additional_data(bytes(aad))
    return decryptor.update(body) + decryptor.finalize()


def aes_cbc_encrypt(
    key: bytes | bytearray, iv: bytes | bytearray, plaintext: bytes | bytearray
) -> bytes:
    """AES-256-CBC encrypt with PKCS#7 padding."""
    encryptor = Cipher(algorithms.AES(bytes(key)), modes.CBC(bytes(iv))).encryptor()
    padder = symmetric_padding.PKCS7(_AES_CBC_BLOCK_SIZE * 8).padder()
    padded = padder.update(bytes(plaintext)) + padder.finalize()
    return encryptor.update(padded) + encryptor.finalize()


def aes_cbc_encrypt_with_trailer(
    key: bytes | bytearray,
    iv: bytes | bytearray,
    plaintext: bytes | bytearray,
    trailer_bytes: int | float,
) -> bytes:
    """CBC encrypt plus ``trailer_bytes`` of zeroed spare room at the end."""
    trailer = _as_trailer_length(trailer_bytes)
    ciphertext = aes_cbc_encrypt(key, iv, plaintext)
    return ciphertext + b"\x00" * trailer


def aes_cbc_decrypt(
    key: bytes | bytearray, iv: bytes | bytearray, ciphertext: bytes | bytearray
) -> bytes:
    """AES-256-CBC decrypt, removing PKCS#7 padding."""
    decryptor = Cipher(algorithms.AES(bytes(key)), modes.CBC(bytes(iv))).decryptor()
    padded = decryptor.update(bytes(ciphertext)) + decryptor.finalize()
    unpadder = symmetric_padding.PKCS7(_AES_CBC_BLOCK_SIZE * 8).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def aes_ctr_encrypt(
    key: bytes | bytearray, counter: bytes | bytearray, plaintext: bytes | bytearray
) -> bytes:
    """AES-256-CTR encrypt with the given 16-byte counter."""
    algorithm = algorithms.AES(bytes(key))
    encryptor = Cipher(algorithm, modes.CTR(bytes(counter))).encryptor()
    return encryptor.update(bytes(plaintext)) + encryptor.finalize()


def aes_ctr_decrypt(
    key: bytes | bytearray, counter: bytes | bytearray, ciphertext: bytes | bytearray
) -> bytes:
    """AES-256-CTR decrypt with the given 16-byte counter."""
    algorithm = algorithms.AES(bytes(key))
    decryptor = Cipher(algorithm, modes.CTR(bytes(counter))).decryptor()
    return decryptor.update(bytes(ciphertext)) + decryptor.finalize()


def hmac_sha256_sign(key: bytes | bytearray, data: HashInput) -> bytes:
    """HMAC-SHA-256 MAC of ``data`` keyed by ``key``."""
    mac = hmac.new(bytes(key), digestmod=hashlib.sha256)
    for chunk in _feed(data):
        mac.update(chunk)
    return mac.digest()


def hmac_sha512_sign(key: bytes | bytearray, data: HashInput) -> bytes:
    """HMAC-SHA-512 MAC of ``data`` keyed by ``key``."""
    mac = hmac.new(bytes(key), digestmod=hashlib.sha512)
    for chunk in _feed(data):
        mac.update(chunk)
    return mac.digest()


def pbkdf2_sha256(
    password: bytes | bytearray, salt: bytes | bytearray, iterations: int, length: int
) -> bytes:
    """PBKDF2-HMAC-SHA-256 (synchronous: fast, no thread pool)."""
    return hashlib.pbkdf2_hmac(
        "sha256", bytes(password), bytes(salt), iterations, length
    )
