"""Post-handshake symmetric channel: AES-GCM with per-direction counters."""

from __future__ import annotations

from zapy._crypto import aes_gcm_decrypt, aes_gcm_encrypt, write_nonce_counter


class WaNoiseSocket:
    """Encrypts outbound frames and decrypts inbound ones, nonces from counters."""

    def __init__(
        self, encrypt_key: bytes | bytearray, decrypt_key: bytes | bytearray
    ) -> None:
        self._encrypt_key = bytes(encrypt_key)
        self._decrypt_key = bytes(decrypt_key)
        self._write_counter = 0
        self._read_counter = 0
        self._write_nonce = bytearray(12)
        self._read_nonce = bytearray(12)

    def encrypt(
        self, frame: bytes | bytearray, additional_data: bytes | bytearray = b""
    ) -> bytes:
        """Encrypt an outbound frame with the next write nonce."""
        write_nonce_counter(self._write_nonce, self._write_counter)
        self._write_counter += 1
        return aes_gcm_encrypt(
            self._encrypt_key,
            bytes(self._write_nonce),
            bytes(frame),
            bytes(additional_data),
        )

    def decrypt(
        self, frame: bytes | bytearray, additional_data: bytes | bytearray = b""
    ) -> bytes:
        """Decrypt an inbound frame with the next read nonce."""
        write_nonce_counter(self._read_nonce, self._read_counter)
        self._read_counter += 1
        return aes_gcm_decrypt(
            self._decrypt_key,
            bytes(self._read_nonce),
            bytes(frame),
            bytes(additional_data),
        )
