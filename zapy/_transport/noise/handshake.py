"""Noise XX-style handshake state: transcript hash, chaining key, cipher key.

Synchronous throughout (the crypto underneath is fast); call ``finish`` to
produce the post-handshake channel.
"""

from __future__ import annotations

from zapy._crypto import (
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    hkdf_split,
    sha256,
    write_nonce_counter,
)
from zapy._transport.noise.socket import WaNoiseSocket

_EMPTY = b""


class WaNoiseHandshake:
    """One side of the Noise handshake message exchange."""

    def __init__(self) -> None:
        self._handshake_hash = _EMPTY
        self._chaining_key = _EMPTY
        self._cipher_key: bytes | None = None
        self._nonce = 0
        self._nonce_scratch = bytearray(12)

    def start(
        self, protocol_name: bytes | bytearray, prologue: bytes | bytearray
    ) -> None:
        """Initialize from the protocol name (hashed unless already 32 bytes)."""
        name = bytes(protocol_name)
        seed = name if len(name) == 32 else sha256(name)
        self._handshake_hash = seed
        self._chaining_key = seed
        self._cipher_key = seed
        self.authenticate(bytes(prologue))

    def authenticate(self, data: bytes | bytearray) -> None:
        """Mix data into the transcript hash."""
        self._handshake_hash = sha256([self._handshake_hash, bytes(data)])

    def mix_into_key(self, key_material: bytes | bytearray) -> None:
        """Mix key material into the chaining key and derive the next cipher key."""
        self._nonce = 0
        new_chaining_key, next_cipher_key = hkdf_split(
            bytes(key_material), self._chaining_key, _EMPTY
        )
        self._chaining_key = new_chaining_key
        self._cipher_key = next_cipher_key

    def encrypt(self, plaintext: bytes | bytearray) -> bytes:
        """Encrypt (and authenticate into the transcript)."""
        if self._cipher_key is None:
            raise ValueError("noise handshake cipher key is not initialized")
        write_nonce_counter(self._nonce_scratch, self._nonce)
        self._nonce += 1
        ciphertext = aes_gcm_encrypt(
            self._cipher_key,
            bytes(self._nonce_scratch),
            bytes(plaintext),
            self._handshake_hash,
        )
        self.authenticate(ciphertext)
        return ciphertext

    def decrypt(self, ciphertext: bytes | bytearray) -> bytes:
        """Decrypt (and authenticate into the transcript)."""
        if self._cipher_key is None:
            raise ValueError("noise handshake cipher key is not initialized")
        write_nonce_counter(self._nonce_scratch, self._nonce)
        self._nonce += 1
        plaintext = aes_gcm_decrypt(
            self._cipher_key,
            bytes(self._nonce_scratch),
            bytes(ciphertext),
            self._handshake_hash,
        )
        self.authenticate(bytes(ciphertext))
        return plaintext

    def finish(self) -> WaNoiseSocket:
        """Derive the post-handshake channel and wipe the handshake state."""
        write_key, read_key = hkdf_split(_EMPTY, self._chaining_key, _EMPTY)
        self._handshake_hash = _EMPTY
        self._chaining_key = _EMPTY
        self._cipher_key = None
        self._nonce = 0
        return WaNoiseSocket(write_key, read_key)
