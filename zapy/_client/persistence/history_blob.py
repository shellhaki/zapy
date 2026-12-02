"""History-blob download helpers (mirrors ``persistence/history-blob.ts``).

# DEVIATION: the TS code streams through Node ``Readable`` pumps; this port
works with blocking binary file objects plus ``asyncio.to_thread`` where a
stream is required, and buffers the (already in-memory) inline payload.
"""

from __future__ import annotations

import asyncio
import gzip
import zlib
from collections.abc import Awaitable
from dataclasses import dataclass
from typing import Any, BinaryIO, Protocol

from zapy._util.bytes import decode_proto_bytes


@dataclass(frozen=True, slots=True)
class WaHistoryBlobSource:
    """Encrypted-blob reference (mirrors ``WaHistoryBlobSource``)."""

    direct_path: str | None = None
    media_key: bytes | str | None = None
    file_sha256: bytes | str | None = None
    file_enc_sha256: bytes | str | None = None


@dataclass(frozen=True, slots=True)
class WaHistoryBlobInlineSource(WaHistoryBlobSource):
    """Blob source carrying the payload inline (bootstrap notifications)."""

    inline_payload: bytes | str | None = None


class WaMediaDecryptTransfer(Protocol):
    """Structural media-transfer leg used by the history-blob helpers."""

    async def download_and_decrypt(
        self,
        *,
        direct_path: str,
        media_type: str,
        media_key: bytes,
        file_sha256: bytes,
        file_enc_sha256: bytes,
    ) -> bytes: ...

    async def download_and_decrypt_stream(
        self,
        *,
        direct_path: str,
        media_type: str,
        media_key: bytes,
        file_sha256: bytes,
        file_enc_sha256: bytes,
    ) -> Any: ...


async def download_history_blob(
    media_transfer: WaMediaDecryptTransfer,
    source: WaHistoryBlobSource,
    media_type: str,
    label: str,
) -> bytes:
    """Fetch and decrypt a history blob (mirrors ``downloadHistoryBlob``)."""
    if not source.direct_path:
        raise ValueError(f"{label} missing directPath")
    media_key = decode_proto_bytes(source.media_key, f"{label} mediaKey")
    file_sha256 = decode_proto_bytes(source.file_sha256, f"{label} fileSha256")
    file_enc_sha256 = decode_proto_bytes(
        source.file_enc_sha256, f"{label} fileEncSha256"
    )
    return await media_transfer.download_and_decrypt(
        direct_path=source.direct_path,
        media_type=media_type,
        media_key=media_key,
        file_sha256=file_sha256,
        file_enc_sha256=file_enc_sha256,
    )


@dataclass(frozen=True, slots=True)
class WaHistoryBlobStream:
    """Decrypted + decompressed blob bytes with a verification handle."""

    inflated: bytes
    verified: Awaitable[Any]


def _already_verified() -> Awaitable[Any]:
    async def _done() -> Any:
        return None

    return _done()


async def open_history_blob_stream(
    media_transfer: WaMediaDecryptTransfer,
    source: WaHistoryBlobSource,
    media_type: str,
    label: str,
    inline_payload: bytes | str | None = None,
) -> WaHistoryBlobStream:
    """Stream a history blob (mirrors ``openHistoryBlobStream``).

    The TS version pipes a decryption pump through ``unzip``; this port
    downloads the (small, already-whole) ciphertext and inflates it with
    ``zlib`` inside ``asyncio.to_thread``.
    """
    if inline_payload:
        raw = decode_proto_bytes(inline_payload, f"{label} inline payload")
        inflated = await asyncio.to_thread(_inflate, bytes(raw))
        return WaHistoryBlobStream(inflated=inflated, verified=_already_verified())
    if not source.direct_path:
        raise ValueError(f"{label} missing directPath")
    stream = await media_transfer.download_and_decrypt_stream(
        direct_path=source.direct_path,
        media_type=media_type,
        media_key=decode_proto_bytes(source.media_key, f"{label} mediaKey"),
        file_sha256=decode_proto_bytes(source.file_sha256, f"{label} fileSha256"),
        file_enc_sha256=decode_proto_bytes(
            source.file_enc_sha256, f"{label} fileEncSha256"
        ),
    )
    plaintext = getattr(stream, "plaintext", stream)
    verified = getattr(stream, "metadata", None)
    if isinstance(plaintext, (bytes, bytearray)):
        raw_bytes = bytes(plaintext)
    else:
        reader: BinaryIO = plaintext
        raw_bytes = await asyncio.to_thread(reader.read)
    inflated = await asyncio.to_thread(_inflate, bytes(raw_bytes))
    if verified is None or not isinstance(verified, Awaitable):

        async def _done() -> Any:
            return None

        verified = _done()
    return WaHistoryBlobStream(inflated=inflated, verified=verified)


def _inflate(raw: bytes) -> bytes:
    try:
        return gzip.decompress(raw)
    except (OSError, EOFError):
        decompressor = zlib.decompressobj(31)
        return decompressor.decompress(raw) + decompressor.flush()


async def flush_pending_writes(pending_writes: list[Awaitable[Any]]) -> None:
    """Await a write batch and empty it in place (mirrors the TS helper)."""
    if not pending_writes:
        return
    pending = list(pending_writes)
    pending_writes.clear()
    await asyncio.gather(*pending)


__all__: list[str] = [
    "WaHistoryBlobInlineSource",
    "WaHistoryBlobSource",
    "WaHistoryBlobStream",
    "WaMediaDecryptTransfer",
    "download_history_blob",
    "flush_pending_writes",
    "open_history_blob_stream",
]
