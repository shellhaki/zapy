"""Media-retry notification crypto (mirrors ``src/media/crypto/media-retry.ts``)."""

from __future__ import annotations

from dataclasses import dataclass

from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import aes_gcm_decrypt, aes_gcm_encrypt
from zapy._crypto.core.random import random_bytes
from zapy._proto import WAProto_pb2
from zapy._util.bytes import assert_byte_length

# AES-GCM nonce size of both media-reupload payloads.
MEDIA_RETRY_IV_SIZE: int = 12

# Media key the RMR key is expanded from, and the AES-256 key it expands to.
_MEDIA_KEY_SIZE: int = 32
_MEDIA_RETRY_KEY_SIZE: int = 32

_MEDIA_RETRY_HKDF_INFO: bytes = "WhatsApp Media Retry Notification".encode("utf-8")


@dataclass(frozen=True, slots=True)
class WaMediaRetryEncryptedPayload:
    """``<enc_p>`` / ``<enc_iv>`` of a media-reupload payload (tag appended)."""

    ciphertext: bytes = b""
    iv: bytes = b""


@dataclass(frozen=True, slots=True)
class WaMediaRetryDecryptInput:
    """Input for :func:`decrypt_media_retry_notification`."""

    # Media key of the original message. Sensitive key material - do not log.
    media_key: bytes = b""
    ciphertext: bytes = b""
    iv: bytes = b""
    # Stanza id of the original message; doubles as the AES-GCM associated data.
    stanza_id: str = ""


def _derive_media_retry_key(media_key: bytes | bytearray) -> bytes:
    """HKDF-SHA-256 over the media key, empty salt, retry-notification context."""
    key = bytes(media_key)
    assert_byte_length(
        key, _MEDIA_KEY_SIZE, f"invalid media key length {len(key)}, expected 32"
    )
    return hkdf(key, None, _MEDIA_RETRY_HKDF_INFO, _MEDIA_RETRY_KEY_SIZE)


def encrypt_server_error_receipt(
    media_key: bytes | bytearray,
    stanza_id: str,
    iv: bytes | bytearray | None = None,
) -> WaMediaRetryEncryptedPayload:
    """Seal the ``ServerErrorReceipt`` a ``server-error`` receipt carries.

    The stanza id is both the payload and the AES-GCM associated data, so
    the blob cannot be replayed against another message. Leave ``iv`` unset
    outside tests.
    """
    key = _derive_media_retry_key(media_key)
    nonce = bytes(iv) if iv is not None else random_bytes(MEDIA_RETRY_IV_SIZE)
    assert_byte_length(
        nonce,
        MEDIA_RETRY_IV_SIZE,
        f"invalid media retry iv length {len(nonce)}, expected 12",
    )
    payload = WAProto_pb2.ServerErrorReceipt(stanzaId=stanza_id)
    ciphertext = aes_gcm_encrypt(
        key, nonce, payload.SerializeToString(), stanza_id.encode("utf-8")
    )
    return WaMediaRetryEncryptedPayload(ciphertext=ciphertext, iv=nonce)


def decrypt_media_retry_notification(
    entry: WaMediaRetryDecryptInput,
) -> WAProto_pb2.MediaRetryNotification:
    """Open the ``<encrypt>`` payload of a ``mediaretry`` notification.

    Callers must still check the decoded ``stanzaId`` against the
    notification's id - a valid auth tag only proves the payload was sealed
    under this media key.
    """
    key = _derive_media_retry_key(entry.media_key)
    nonce = bytes(entry.iv)
    assert_byte_length(
        nonce,
        MEDIA_RETRY_IV_SIZE,
        f"invalid media retry iv length {len(nonce)}, expected 12",
    )
    plaintext = aes_gcm_decrypt(
        key, nonce, bytes(entry.ciphertext), entry.stanza_id.encode("utf-8")
    )
    decoded = WAProto_pb2.MediaRetryNotification()
    decoded.ParseFromString(plaintext)
    return decoded


__all__ = [
    "MEDIA_RETRY_IV_SIZE",
    "WaMediaRetryDecryptInput",
    "WaMediaRetryEncryptedPayload",
    "decrypt_media_retry_notification",
    "encrypt_server_error_receipt",
]
