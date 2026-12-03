"""WhatsApp media payload encryption (mirrors ``src/media/crypto/``).

AES-256-CBC + HMAC-SHA-256 + SHA-256 hashes + streaming sidecar, with
buffer-only and streaming variants for upload, download, and disk-staged
encryption. All primitives are synchronous (the oracle's ``async`` only
wraps a thread pool); the streaming pumps are ``async`` because they drive
byte iterators and temp files.

The HKDF ``info`` table is a verbatim copy of the ``WA_MEDIA_HKDF_INFO``
rows in ``src/protocol/media.ts`` (kept here because that protocol module
is outside this layer's scope).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import tempfile
from collections.abc import AsyncIterator
from typing import BinaryIO

from cryptography.hazmat.primitives import padding as symmetric_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import (
    aes_cbc_decrypt,
    aes_cbc_encrypt_with_trailer,
    hmac_sha256_sign,
    sha256,
)
from zapy._crypto.core.random import random_bytes
from zapy._media.constants import (
    ENC_KEY_END,
    ENC_KEY_START,
    HMAC_TRUNCATED_SIZE,
    IV_SIZE,
    MAC_KEY_END,
    MAC_KEY_START,
    MEDIA_HKDF_SIZE,
    SIDECAR_CHUNK_SIZE,
    SIDECAR_HMAC_SIZE,
)
from zapy._media.container import WaStreamableScanner, scan_streamable
from zapy._media.types import (
    WaMediaDecryptionResult,
    WaMediaDecryptReadableOptions,
    WaMediaDerivedKeys,
    WaMediaEncryptionResult,
    WaMediaFileEncryptionResult,
    WaMediaReadableDecryptionResult,
    WaMediaReadableDecryptionResultMetadata,
    WaMediaReadableEncryptionMetadata,
    WaMediaReadableEncryptionResult,
)
from zapy._util.bytes import assert_byte_length, uint8_timing_safe_equal

_AES_BLOCK_SIZE: int = 16
_CHUNK_SIZE: int = 65_536

# Verbatim ``WA_MEDIA_HKDF_INFO`` rows from ``src/protocol/media.ts``.
_MEDIA_HKDF_INFO: dict[str, bytes] = {
    "document": "WhatsApp Document Keys".encode("utf-8"),
    "image": "WhatsApp Image Keys".encode("utf-8"),
    "sticker": "WhatsApp Image Keys".encode("utf-8"),
    "xma-image": "WhatsApp Image Keys".encode("utf-8"),
    "video": "WhatsApp Video Keys".encode("utf-8"),
    "gif": "WhatsApp Video Keys".encode("utf-8"),
    "audio": "WhatsApp Audio Keys".encode("utf-8"),
    "ptt": "WhatsApp Audio Keys".encode("utf-8"),
    "md-app-state": "WhatsApp App State Keys".encode("utf-8"),
    "md-msg-hist": "WhatsApp History Keys".encode("utf-8"),
    "history": "WhatsApp History Keys".encode("utf-8"),
    "group-history": "Group History".encode("utf-8"),
    "sticker-pack": "WhatsApp Sticker Pack Keys".encode("utf-8"),
    "thumbnail-sticker-pack": "WhatsApp Sticker Pack Thumbnail Keys".encode("utf-8"),
    "thumbnail-link": "WhatsApp Link Thumbnail Keys".encode("utf-8"),
}


def _get_wa_media_hkdf_info(media_type: str) -> bytes:
    """HKDF ``info`` for a media type (mirrors ``getWaMediaHkdfInfo``)."""
    info = _MEDIA_HKDF_INFO.get(media_type)
    if info is None:
        raise ValueError(f"unsupported media type: {media_type}")
    return info


def _media_type_to_hkdf_info(media_type: str) -> bytes:
    if media_type == "ptv":
        return _get_wa_media_hkdf_info("video")
    if media_type == "history":
        return _get_wa_media_hkdf_info("md-msg-hist")
    return _get_wa_media_hkdf_info(media_type)


def _compute_first_frame_sidecar(
    mac_key: bytes, iv: bytes, ciphertext: bytes, first_frame_length: int
) -> bytes:
    aligned = (first_frame_length + _AES_BLOCK_SIZE - 1) // _AES_BLOCK_SIZE
    aligned *= _AES_BLOCK_SIZE
    digest = hmac_sha256_sign(mac_key, [iv, ciphertext[:aligned]])
    return digest[:SIDECAR_HMAC_SIZE]


class _SidecarAccumulator:
    """Incremental streaming-sidecar builder (mirrors ``SidecarAccumulator``)."""

    def __init__(self, mac_key: bytes, estimated_size: int = 0) -> None:
        self._mac_key = bytes(mac_key)
        safe = estimated_size if estimated_size > 0 else 0
        estimated = max((safe + SIDECAR_CHUNK_SIZE - 1) // SIDECAR_CHUNK_SIZE + 1, 16)
        self._result = bytearray(estimated * SIDECAR_HMAC_SIZE)
        self._result_offset = 0
        self._total_pushed = 0
        self._window = bytearray(IV_SIZE + SIDECAR_CHUNK_SIZE)
        self._window_offset = 0
        self._next_chunk_start = 0

    def push(self, data: bytes | bytearray) -> None:
        src_offset = 0
        while src_offset < len(data):
            window_end = self._next_chunk_start + IV_SIZE + SIDECAR_CHUNK_SIZE
            remaining = window_end - self._total_pushed
            to_copy = min(remaining, len(data) - src_offset)
            self._window[self._window_offset : self._window_offset + to_copy] = data[
                src_offset : src_offset + to_copy
            ]
            self._window_offset += to_copy
            self._total_pushed += to_copy
            src_offset += to_copy
            if self._total_pushed == window_end:
                self._flush_chunk()

    def finish(self) -> bytes:
        if self._window_offset > 0:
            self._flush_chunk()
        return bytes(self._result[: self._result_offset])

    def _flush_chunk(self) -> None:
        digest = hmac.new(
            self._mac_key, bytes(self._window[: self._window_offset]), hashlib.sha256
        ).digest()
        if self._result_offset + SIDECAR_HMAC_SIZE > len(self._result):
            grown = bytearray(len(self._result) * 2)
            grown[: len(self._result)] = self._result
            self._result = grown
        self._result[self._result_offset : self._result_offset + SIDECAR_HMAC_SIZE] = (
            digest[:SIDECAR_HMAC_SIZE]
        )
        self._result_offset += SIDECAR_HMAC_SIZE

        self._next_chunk_start += SIDECAR_CHUNK_SIZE
        overlap = bytes(
            self._window[self._window_offset - IV_SIZE : self._window_offset]
        )
        self._window[0:IV_SIZE] = overlap
        self._window_offset = IV_SIZE


class WaMediaCrypto:
    """WhatsApp media payload encryption/decryption (mirrors ``WaMediaCrypto``)."""

    @staticmethod
    def generate_media_key() -> bytes:
        """Generate a fresh 32-byte media key for :meth:`derive_keys`."""
        return random_bytes(32)

    @staticmethod
    def derive_keys(
        media_type: str, media_key: bytes | bytearray
    ) -> WaMediaDerivedKeys:
        """Derive the per-type AES IV, AES key and MAC key from ``media_key``."""
        key = bytes(media_key)
        assert_byte_length(key, 32, f"invalid media key length {len(key)}, expected 32")
        expanded = hkdf(
            key, None, _media_type_to_hkdf_info(media_type), MEDIA_HKDF_SIZE
        )
        return WaMediaDerivedKeys(
            iv=expanded[:IV_SIZE],
            enc_key=expanded[ENC_KEY_START:ENC_KEY_END],
            mac_key=expanded[MAC_KEY_START:MAC_KEY_END],
        )

    @staticmethod
    def encrypt_bytes(
        media_type: str,
        media_key: bytes | bytearray,
        plaintext: bytes | bytearray,
        sidecar: bool = True,
        first_frame_length: int | None = None,
    ) -> WaMediaEncryptionResult:
        """Encrypt a buffer, with sidecar (unless disabled) and first-frame sidecar."""
        plain = bytes(plaintext)
        keys = WaMediaCrypto.derive_keys(media_type, media_key)
        padded = aes_cbc_encrypt_with_trailer(
            keys.enc_key, keys.iv, plain, HMAC_TRUNCATED_SIZE
        )
        cipher_length = len(padded) - HMAC_TRUNCATED_SIZE
        ciphertext = padded[:cipher_length]

        mac = hmac_sha256_sign(keys.mac_key, [keys.iv, ciphertext])
        ciphertext_hmac = ciphertext + mac[:HMAC_TRUNCATED_SIZE]

        streaming_sidecar: bytes | None = None
        if sidecar and scan_streamable(plain) is not False:
            acc = _SidecarAccumulator(keys.mac_key, len(plain))
            acc.push(keys.iv)
            acc.push(ciphertext)
            acc.push(mac[:HMAC_TRUNCATED_SIZE])
            streaming_sidecar = acc.finish()

        first_frame_sidecar: bytes | None = None
        if first_frame_length is not None:
            first_frame_sidecar = _compute_first_frame_sidecar(
                keys.mac_key, keys.iv, ciphertext, first_frame_length
            )

        return WaMediaEncryptionResult(
            ciphertext_hmac=ciphertext_hmac,
            file_sha256=sha256(plain),
            file_enc_sha256=sha256(ciphertext_hmac),
            streaming_sidecar=streaming_sidecar,
            first_frame_sidecar=first_frame_sidecar,
        )

    @staticmethod
    def decrypt_bytes(
        media_type: str,
        media_key: bytes | bytearray,
        ciphertext_hmac: bytes | bytearray,
        expected_file_sha256: bytes | bytearray | None = None,
        expected_file_enc_sha256: bytes | bytearray | None = None,
        skip_mac_verification: bool = False,
    ) -> WaMediaDecryptionResult:
        """Decrypt a ``ciphertext||mac`` buffer, verifying hashes and the MAC."""
        raw = bytes(ciphertext_hmac)
        if len(raw) < HMAC_TRUNCATED_SIZE:
            raise ValueError(f"ciphertext too short: {len(raw)}")

        if expected_file_enc_sha256 is not None:
            computed = sha256(raw)
            if not uint8_timing_safe_equal(computed, bytes(expected_file_enc_sha256)):
                raise ValueError("encrypted file hash mismatch")

        keys = WaMediaCrypto.derive_keys(media_type, media_key)
        ciphertext = raw[: len(raw) - HMAC_TRUNCATED_SIZE]
        expected_mac = raw[len(raw) - HMAC_TRUNCATED_SIZE :]

        if not skip_mac_verification:
            mac = hmac_sha256_sign(keys.mac_key, [keys.iv, ciphertext])
            if not uint8_timing_safe_equal(mac[:HMAC_TRUNCATED_SIZE], expected_mac):
                raise ValueError("media MAC mismatch")

        plaintext = aes_cbc_decrypt(keys.enc_key, keys.iv, ciphertext)
        file_sha256 = sha256(plaintext)
        if expected_file_sha256 is not None and not uint8_timing_safe_equal(
            file_sha256, bytes(expected_file_sha256)
        ):
            raise ValueError("plaintext file hash mismatch")

        file_enc_sha256 = (
            bytes(expected_file_enc_sha256)
            if expected_file_enc_sha256 is not None
            else sha256(raw)
        )
        return WaMediaDecryptionResult(
            plaintext=plaintext,
            file_sha256=file_sha256,
            file_enc_sha256=file_enc_sha256,
        )

    @staticmethod
    async def encrypt_readable(
        media_type: str,
        media_key: bytes | bytearray,
        plaintext: AsyncIterator[bytes] | BinaryIO,
        sidecar: bool = True,
        first_frame_length: int | None = None,
        expected_file_size: int | None = None,
    ) -> WaMediaReadableEncryptionResult:
        """Stream-encrypt; the metadata awaitable resolves after the stream ends."""
        keys = WaMediaCrypto.derive_keys(media_type, media_key)
        loop = asyncio.get_running_loop()
        future: asyncio.Future[WaMediaReadableEncryptionMetadata] = loop.create_future()

        async def _encrypted() -> AsyncIterator[bytes]:
            holder: dict[str, WaMediaReadableEncryptionMetadata] = {}
            try:
                async for piece in _pump_encryption_collect(
                    _coerce_plain_chunks(plaintext),
                    keys,
                    sidecar,
                    first_frame_length,
                    expected_file_size,
                    holder,
                ):
                    yield piece
            except BaseException as error:
                if not future.done():
                    future.set_exception(error)
                raise
            if not future.done():
                future.set_result(holder["metadata"])

        return WaMediaReadableEncryptionResult(encrypted=_encrypted(), metadata=future)

    @staticmethod
    async def encrypt_to_file(
        media_type: str,
        media_key: bytes | bytearray,
        plaintext: AsyncIterator[bytes] | BinaryIO,
        sidecar: bool = True,
        first_frame_length: int | None = None,
        expected_file_size: int | None = None,
    ) -> WaMediaFileEncryptionResult:
        """Encrypt ``plaintext`` to a temp file; remove it on failure."""
        keys = WaMediaCrypto.derive_keys(media_type, media_key)
        fd, file_path = tempfile.mkstemp(prefix="zapy-enc-")
        os.close(fd)
        try:
            metadata = await _pump_encryption_to_path(
                _coerce_plain_chunks(plaintext),
                keys,
                file_path,
                sidecar,
                first_frame_length,
                expected_file_size,
            )
            file_size = os.path.getsize(file_path)
            return WaMediaFileEncryptionResult(
                file_path=file_path,
                file_size=file_size,
                file_sha256=metadata.file_sha256,
                file_enc_sha256=metadata.file_enc_sha256,
                plaintext_length=metadata.plaintext_length,
                streaming_sidecar=metadata.streaming_sidecar,
                first_frame_sidecar=metadata.first_frame_sidecar,
            )
        except BaseException:
            try:
                os.unlink(file_path)
            except OSError:
                pass
            raise

    @staticmethod
    async def cleanup_encrypted_file(file_path: str) -> None:
        """Remove a temp file from :meth:`encrypt_to_file` (missing files ignored)."""
        try:
            await asyncio.to_thread(os.unlink, file_path)
        except OSError:
            pass

    @staticmethod
    async def decrypt_readable(
        encrypted: AsyncIterator[bytes] | BinaryIO,
        options: WaMediaDecryptReadableOptions,
    ) -> WaMediaReadableDecryptionResult:
        """Stream-decrypt; the metadata awaitable resolves after the stream ends."""
        keys = WaMediaCrypto.derive_keys(options.media_type, options.media_key)
        loop = asyncio.get_running_loop()
        future: asyncio.Future[WaMediaReadableDecryptionResultMetadata] = (
            loop.create_future()
        )

        async def _plaintext() -> AsyncIterator[bytes]:
            holder: dict[str, WaMediaReadableDecryptionResultMetadata] = {}
            try:
                async for piece in _pump_decryption_collect(
                    _coerce_plain_chunks(encrypted), keys, options, holder
                ):
                    yield piece
            except BaseException as error:
                if not future.done():
                    future.set_exception(error)
                raise
            if not future.done():
                future.set_result(holder["metadata"])

        return WaMediaReadableDecryptionResult(plaintext=_plaintext(), metadata=future)

    @staticmethod
    def encrypted_length(plaintext_length: int) -> int:
        """Ciphertext byte length (AES-CBC padded + 10-byte MAC)."""
        if isinstance(plaintext_length, bool) or not isinstance(plaintext_length, int):
            raise ValueError(f"invalid plaintext length {plaintext_length}")
        if plaintext_length < 0:
            raise ValueError(f"invalid plaintext length {plaintext_length}")
        padded_length = ((plaintext_length + 1 + 15) // 16) * 16
        return padded_length + HMAC_TRUNCATED_SIZE


async def _coerce_plain_chunks(
    source: AsyncIterator[bytes] | BinaryIO,
) -> AsyncIterator[bytes]:
    read = getattr(source, "read", None)
    if callable(read):
        while True:
            chunk = await asyncio.to_thread(read, _CHUNK_SIZE)
            if not chunk:
                break
            yield bytes(chunk)
        return
    if isinstance(source, AsyncIterator):
        async for chunk in source:
            if len(chunk) == 0:
                continue
            yield bytes(chunk)
        return
    raise ValueError("media crypto received unsupported source type")


async def _pump_encryption_collect(
    plaintext: AsyncIterator[bytes],
    keys: WaMediaDerivedKeys,
    compute_sidecar: bool,
    first_frame_length: int | None,
    expected_file_size: int | None,
    holder: dict[str, WaMediaReadableEncryptionMetadata],
) -> AsyncIterator[bytes]:
    encryptor = Cipher(algorithms.AES(keys.enc_key), modes.CBC(keys.iv)).encryptor()
    padder = symmetric_padding.PKCS7(_AES_BLOCK_SIZE * 8).padder()
    plain_hash = hashlib.sha256()
    enc_hash = hashlib.sha256()
    mac = hmac.new(keys.mac_key, digestmod=hashlib.sha256)
    sidecar = (
        _SidecarAccumulator(keys.mac_key, expected_file_size or 0)
        if compute_sidecar
        else None
    )
    scanner = WaStreamableScanner() if compute_sidecar else None
    ff_target = (
        IV_SIZE
        + ((first_frame_length + _AES_BLOCK_SIZE - 1) // _AES_BLOCK_SIZE)
        * _AES_BLOCK_SIZE
        if first_frame_length is not None
        else 0
    )
    ff_chunks: list[bytes] = [keys.iv] if ff_target > 0 else []
    ff_collected = IV_SIZE if ff_target > 0 else 0
    plaintext_length = 0

    mac.update(keys.iv)
    if sidecar is not None:
        sidecar.push(keys.iv)

    async def _consume(raw: bytes) -> AsyncIterator[bytes]:
        nonlocal ff_collected, sidecar
        if len(raw) == 0:
            return
        mac.update(raw)
        enc_hash.update(raw)
        if sidecar is not None:
            sidecar.push(raw)
        if ff_collected < ff_target:
            need = ff_target - ff_collected
            ff_chunks.append(raw[: min(need, len(raw))])
            ff_collected += len(raw)
        yield raw

    try:
        async for chunk in plaintext:
            if len(chunk) == 0:
                continue
            plaintext_length += len(chunk)
            plain_hash.update(chunk)
            if scanner is not None and scanner.verdict is None:
                scanner.push(chunk)
                if scanner.verdict is False:
                    sidecar = None
            encrypted_part = encryptor.update(padder.update(chunk))
            async for piece in _consume(encrypted_part):
                yield piece
        tail = encryptor.update(padder.finalize()) + encryptor.finalize()
        async for piece in _consume(tail):
            yield piece

        signature = mac.digest()[:HMAC_TRUNCATED_SIZE]
        enc_hash.update(signature)
        if sidecar is not None:
            sidecar.push(signature)
        yield signature

        first_frame_sidecar: bytes | None = None
        if ff_target > 0:
            first_frame_sidecar = hmac_sha256_sign(keys.mac_key, ff_chunks)[
                :SIDECAR_HMAC_SIZE
            ]

        holder["metadata"] = WaMediaReadableEncryptionMetadata(
            file_sha256=plain_hash.digest(),
            file_enc_sha256=enc_hash.digest(),
            plaintext_length=plaintext_length,
            streaming_sidecar=sidecar.finish() if sidecar is not None else None,
            first_frame_sidecar=first_frame_sidecar,
        )
    except BaseException:
        # The caller-owned stream wrappers observe the failure via the future.
        raise


async def _pump_encryption_to_path(
    plaintext: AsyncIterator[bytes],
    keys: WaMediaDerivedKeys,
    file_path: str,
    compute_sidecar: bool,
    first_frame_length: int | None,
    expected_file_size: int | None,
) -> WaMediaReadableEncryptionMetadata:
    holder: dict[str, WaMediaReadableEncryptionMetadata] = {}

    def _write(chunks: list[bytes]) -> None:
        with open(file_path, "wb") as handle:
            for piece in chunks:
                handle.write(piece)

    collected: list[bytes] = []

    async def _collect() -> None:
        async for piece in _pump_encryption_collect(
            plaintext,
            keys,
            compute_sidecar,
            first_frame_length,
            expected_file_size,
            holder,
        ):
            collected.append(bytes(piece))

    await _collect()
    await asyncio.to_thread(_write, collected)
    return holder["metadata"]


async def _pump_decryption_collect(
    encrypted: AsyncIterator[bytes],
    keys: WaMediaDerivedKeys,
    options: WaMediaDecryptReadableOptions,
    holder: dict[str, WaMediaReadableDecryptionResultMetadata],
) -> AsyncIterator[bytes]:
    decryptor = Cipher(algorithms.AES(keys.enc_key), modes.CBC(keys.iv)).decryptor()
    unpadder = symmetric_padding.PKCS7(_AES_BLOCK_SIZE * 8).unpadder()
    plain_hash = hashlib.sha256()
    enc_hash = hashlib.sha256()
    mac = hmac.new(keys.mac_key, digestmod=hashlib.sha256)
    trailing = bytearray(HMAC_TRUNCATED_SIZE)
    trailing_length = 0
    pending = bytearray()

    async def _consume(part: bytes) -> AsyncIterator[bytes]:
        # CBC outputs the padded tail, so the final block stays buffered
        # until the end, where the PKCS#7 unpadder strips it at once.
        mac.update(part)
        pending.extend(part)
        if len(pending) > _AES_BLOCK_SIZE:
            take = (
                (len(pending) - _AES_BLOCK_SIZE) // _AES_BLOCK_SIZE
            ) * _AES_BLOCK_SIZE
            block = bytes(pending[:take])
            del pending[:take]
            decrypted = decryptor.update(block)
            if len(decrypted) > 0:
                plain_hash.update(decrypted)
                yield decrypted

    mac.update(keys.iv)
    try:
        async for chunk in encrypted:
            if len(chunk) == 0:
                continue
            enc_hash.update(chunk)
            total = trailing_length + len(chunk)
            if total <= HMAC_TRUNCATED_SIZE:
                trailing[trailing_length:total] = chunk
                trailing_length = total
                continue

            cipher_length = total - HMAC_TRUNCATED_SIZE
            from_trailing = min(trailing_length, cipher_length)
            if from_trailing > 0:
                async for piece in _consume(bytes(trailing[:from_trailing])):
                    yield piece
            from_bytes = cipher_length - from_trailing
            if from_bytes > 0:
                async for piece in _consume(chunk[:from_bytes]):
                    yield piece
            keep_from_trailing = trailing_length - from_trailing
            if keep_from_trailing > 0:
                trailing[0:keep_from_trailing] = trailing[from_trailing:trailing_length]
            trailing[keep_from_trailing:HMAC_TRUNCATED_SIZE] = chunk[from_bytes:]
            trailing_length = HMAC_TRUNCATED_SIZE

        if trailing_length != HMAC_TRUNCATED_SIZE:
            raise ValueError(f"ciphertext too short: {trailing_length}")

        if not options.skip_mac_verification:
            signature = mac.digest()[:HMAC_TRUNCATED_SIZE]
            if not uint8_timing_safe_equal(signature, bytes(trailing)):
                raise ValueError("media MAC mismatch")

        head = bytes(pending[:-_AES_BLOCK_SIZE])
        last = bytes(pending[-_AES_BLOCK_SIZE:])
        pending.clear()
        final_dec = (
            decryptor.update(head) + decryptor.update(last) + decryptor.finalize()
        )
        unpadded = unpadder.update(final_dec) + unpadder.finalize()
        if len(unpadded) > 0:
            plain_hash.update(unpadded)
            yield unpadded

        file_sha256 = plain_hash.digest()
        file_enc_sha256 = enc_hash.digest()
        if options.expected_file_enc_sha256 is not None and not uint8_timing_safe_equal(
            file_enc_sha256, bytes(options.expected_file_enc_sha256)
        ):
            raise ValueError("encrypted file hash mismatch")
        if options.expected_file_sha256 is not None and not uint8_timing_safe_equal(
            file_sha256, bytes(options.expected_file_sha256)
        ):
            raise ValueError("plaintext file hash mismatch")

        holder["metadata"] = WaMediaReadableDecryptionResultMetadata(
            file_sha256=file_sha256, file_enc_sha256=file_enc_sha256
        )
    except BaseException:
        raise


__all__ = ["WaMediaCrypto"]
