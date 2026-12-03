"""Port of ``src/media/crypto/__tests__/media-crypto.test.ts``."""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest

from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import aes_gcm_encrypt
from zapy._media import (
    MEDIA_RETRY_IV_SIZE,
    WaMediaCrypto,
    decrypt_media_retry_notification,
    encrypt_server_error_receipt,
)
from zapy._media.crypto.media_retry import WaMediaRetryDecryptInput
from zapy._media.types import WaMediaDecryptReadableOptions
from zapy._proto import WAProto_pb2
from zapy._util.bytes import bytes_to_hex

_STANZA_ID = "3EB0RMRTEST01"


def _fixed_media_key() -> bytes:
    return bytes(range(32))


def _fixed_iv() -> bytes:
    return bytes(0xA0 + index for index in range(MEDIA_RETRY_IV_SIZE))


def _seal_notification(
    media_key: bytes,
    iv: bytes,
    stanza_id: str,
    payload: WAProto_pb2.MediaRetryNotification,
) -> bytes:
    key = hkdf(media_key, None, "WhatsApp Media Retry Notification".encode("utf-8"), 32)
    return aes_gcm_encrypt(
        key, iv, payload.SerializeToString(), stanza_id.encode("utf-8")
    )


def test_encrypt_decrypt_bytes_round_trip_and_hash_validation() -> None:
    media_key = WaMediaCrypto.generate_media_key()
    plaintext = bytes([1, 2, 3, 4, 5, 6])

    encrypted = WaMediaCrypto.encrypt_bytes("image", media_key, plaintext)
    assert len(encrypted.ciphertext_hmac) > len(plaintext)
    assert encrypted.streaming_sidecar is not None
    assert len(encrypted.streaming_sidecar) > 0

    decrypted = WaMediaCrypto.decrypt_bytes(
        "image",
        media_key,
        encrypted.ciphertext_hmac,
        encrypted.file_sha256,
        encrypted.file_enc_sha256,
    )
    assert decrypted.plaintext == plaintext

    with pytest.raises(ValueError, match="plaintext file hash mismatch"):
        WaMediaCrypto.decrypt_bytes(
            "image", media_key, encrypted.ciphertext_hmac, bytes(32)
        )


def test_decrypt_bytes_rejects_tampered_mac_unless_skipped() -> None:
    media_key = WaMediaCrypto.generate_media_key()
    plaintext = bytes([1, 2, 3, 4, 5, 6, 7, 8])
    encrypted = WaMediaCrypto.encrypt_bytes("image", media_key, plaintext)

    tampered = bytearray(encrypted.ciphertext_hmac)
    tampered[-1] ^= 0x01

    with pytest.raises(ValueError, match="media MAC mismatch"):
        WaMediaCrypto.decrypt_bytes("image", media_key, bytes(tampered))

    bypassed = WaMediaCrypto.decrypt_bytes(
        "image", media_key, bytes(tampered), None, None, True
    )
    assert bypassed.plaintext == plaintext


async def test_decrypt_readable_rejects_tampered_mac_unless_skipped() -> None:
    def _pattern(length: int) -> bytes:
        return bytes(index % 251 for index in range(length))

    async def _chunked(data: bytes, sizes: list[int]) -> AsyncIterator[bytes]:
        offset = 0
        index = 0
        while offset < len(data):
            size = sizes[index % len(sizes)]
            yield data[offset : offset + size]
            offset += size
            index += 1

    async def _drain(stream: AsyncIterator[bytes]) -> bytes:
        parts = [chunk async for chunk in stream]
        return b"".join(parts)

    media_key = WaMediaCrypto.generate_media_key()
    plaintext = _pattern(4096)
    prepared = await WaMediaCrypto.encrypt_readable(
        "audio", media_key, _chunked(plaintext, [1024])
    )
    ciphertext = await _drain(prepared.encrypted)
    await prepared.metadata

    tampered = bytearray(ciphertext)
    tampered[-1] ^= 0x01

    strict = await WaMediaCrypto.decrypt_readable(
        _chunked(bytes(tampered), [1024]),
        WaMediaDecryptReadableOptions(media_type="audio", media_key=media_key),
    )
    with pytest.raises(ValueError, match="media MAC mismatch"):
        await _drain(strict.plaintext)
    with pytest.raises(ValueError, match="media MAC mismatch"):
        await strict.metadata

    bypassed = await WaMediaCrypto.decrypt_readable(
        _chunked(bytes(tampered), [1024]),
        WaMediaDecryptReadableOptions(
            media_type="audio", media_key=media_key, skip_mac_verification=True
        ),
    )
    assert await _drain(bypassed.plaintext) == plaintext
    await bypassed.metadata


async def test_encrypt_readable_matches_byte_encryption_for_large_payloads() -> None:
    def _pattern(length: int) -> bytes:
        return bytes(index % 251 for index in range(length))

    async def _chunked(data: bytes, sizes: list[int]) -> AsyncIterator[bytes]:
        offset = 0
        index = 0
        while offset < len(data):
            size = sizes[index % len(sizes)]
            yield data[offset : offset + size]
            offset += size
            index += 1

    media_key = WaMediaCrypto.generate_media_key()
    plaintext = _pattern(200_000)

    encrypted_bytes = WaMediaCrypto.encrypt_bytes("video", media_key, plaintext)
    prepared = await WaMediaCrypto.encrypt_readable(
        "video", media_key, _chunked(plaintext, [1, 7, 31, 4096, 3, 16384])
    )
    ciphertext = b"".join([chunk async for chunk in prepared.encrypted])
    metadata = await prepared.metadata

    assert ciphertext == encrypted_bytes.ciphertext_hmac
    assert metadata.file_sha256 == encrypted_bytes.file_sha256
    assert metadata.file_enc_sha256 == encrypted_bytes.file_enc_sha256
    assert metadata.streaming_sidecar == encrypted_bytes.streaming_sidecar
    assert metadata.plaintext_length == len(plaintext)


async def test_decrypt_readable_round_trips_fragmented_payloads() -> None:
    async def _chunked(data: bytes, sizes: list[int]) -> AsyncIterator[bytes]:
        offset = 0
        index = 0
        while offset < len(data):
            size = sizes[index % len(sizes)]
            yield data[offset : offset + size]
            offset += size
            index += 1

    for size in (0, 1, 15, 16, 17, 31, 32, 33, 100, 1000, 150_000):
        media_key = WaMediaCrypto.generate_media_key()
        plaintext = bytes(index % 251 for index in range(size))
        prepared = await WaMediaCrypto.encrypt_readable(
            "audio", media_key, _chunked(plaintext, [5, 7, 11, 4096])
        )
        ciphertext = b"".join([chunk async for chunk in prepared.encrypted])
        encrypted_metadata = await prepared.metadata

        decrypted = await WaMediaCrypto.decrypt_readable(
            _chunked(ciphertext, [2, 3, 5, 7, 8191]),
            WaMediaDecryptReadableOptions(
                media_type="audio",
                media_key=media_key,
                expected_file_sha256=encrypted_metadata.file_sha256,
                expected_file_enc_sha256=encrypted_metadata.file_enc_sha256,
            ),
        )
        assert b"".join([chunk async for chunk in decrypted.plaintext]) == plaintext
        resolved = await decrypted.metadata
        assert resolved.file_sha256 == encrypted_metadata.file_sha256
        assert resolved.file_enc_sha256 == encrypted_metadata.file_enc_sha256


def test_decrypt_bytes_opens_oracle_ciphertext() -> None:
    """Golden vector recorded from the TS oracle (``encryptBytes``)."""
    media_key = bytes([7] * 32)
    ciphertext_hmac = bytes.fromhex(
        "5f57d27722ec3dbace13c8c62335379612c830a051ed9339e9f4"
    )
    decrypted = WaMediaCrypto.decrypt_bytes(
        "image",
        media_key,
        ciphertext_hmac,
        bytes.fromhex(
            "7192385c3c0605de55bb9476ce1d90748190ecb32a8eed7f5207b30cf6a1fe89"
        ),
        bytes.fromhex(
            "3fac48d64d54e572ec6c11d7eb71999cb240ff648e65683e5376a6c95f5a4e94"
        ),
    )
    assert decrypted.plaintext == bytes([1, 2, 3, 4, 5, 6])


def test_media_retry_request_matches_wa_web_payload() -> None:
    payload = encrypt_server_error_receipt(_fixed_media_key(), _STANZA_ID, _fixed_iv())
    assert bytes_to_hex(payload.ciphertext) == (
        "452b8a6b77056e26e155ee876a78fe2ad5fa6b945d78a1da315ce420e00cb4"
    )
    assert payload.iv == _fixed_iv()


def test_media_retry_request_generates_fresh_iv_when_omitted() -> None:
    media_key = _fixed_media_key()
    first = encrypt_server_error_receipt(media_key, _STANZA_ID)
    second = encrypt_server_error_receipt(media_key, _STANZA_ID)

    assert len(first.iv) == MEDIA_RETRY_IV_SIZE
    assert len(second.iv) == MEDIA_RETRY_IV_SIZE
    assert first.iv != second.iv
    assert first.ciphertext != second.ciphertext


def test_media_retry_notification_decrypts_to_reupload_result() -> None:
    media_key = _fixed_media_key()
    iv = _fixed_iv()
    ciphertext = _seal_notification(
        media_key,
        iv,
        _STANZA_ID,
        WAProto_pb2.MediaRetryNotification(
            stanzaId=_STANZA_ID,
            directPath="/v/t62.7118-24/reuploaded",
            result=WAProto_pb2.MediaRetryNotification.ResultType.Value("SUCCESS"),
        ),
    )

    decoded = decrypt_media_retry_notification(
        WaMediaRetryDecryptInput(
            media_key=media_key,
            ciphertext=ciphertext,
            iv=iv,
            stanza_id=_STANZA_ID,
        )
    )
    assert decoded.stanzaId == _STANZA_ID
    assert decoded.directPath == "/v/t62.7118-24/reuploaded"
    assert decoded.result == WAProto_pb2.MediaRetryNotification.ResultType.Value(
        "SUCCESS"
    )


def test_media_retry_notification_bound_to_stanza_id() -> None:
    media_key = _fixed_media_key()
    iv = _fixed_iv()
    ciphertext = _seal_notification(
        media_key,
        iv,
        _STANZA_ID,
        WAProto_pb2.MediaRetryNotification(stanzaId=_STANZA_ID),
    )
    with pytest.raises(Exception):
        decrypt_media_retry_notification(
            WaMediaRetryDecryptInput(
                media_key=media_key,
                ciphertext=ciphertext,
                iv=iv,
                stanza_id="ANOTHERID",
            )
        )


def test_media_retry_rejects_wrong_sized_key_or_iv() -> None:
    media_key = _fixed_media_key()
    with pytest.raises(ValueError, match="invalid media key length"):
        encrypt_server_error_receipt(bytes(16), _STANZA_ID)
    with pytest.raises(ValueError, match="invalid media retry iv length"):
        encrypt_server_error_receipt(media_key, _STANZA_ID, bytes(16))
    with pytest.raises(ValueError, match="invalid media retry iv length"):
        decrypt_media_retry_notification(
            WaMediaRetryDecryptInput(
                media_key=media_key,
                ciphertext=bytes(32),
                iv=bytes(16),
                stanza_id=_STANZA_ID,
            )
        )
