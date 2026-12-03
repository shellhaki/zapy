"""Media transfer value types (mirrors ``src/media/types.ts``)."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable
from dataclasses import dataclass
from typing import Any, Literal

from zapy._infra.log import Logger

MediaKind = Literal["image", "video", "audio", "document", "sticker", "ptv"]

MediaCryptoType = Literal[
    "image",
    "video",
    "audio",
    "document",
    "sticker",
    "ptv",
    "ptt",
    "gif",
    "history",
    "group-history",
    "md-app-state",
    "md-msg-hist",
    "xma-image",
    "sticker-pack",
    "thumbnail-sticker-pack",
    "thumbnail-link",
]


@dataclass(frozen=True, slots=True)
class WaMediaConnHost:
    """One media-CDN host plus whether it is the fallback."""

    hostname: str = ""
    is_fallback: bool = False


@dataclass(frozen=True, slots=True)
class WaMediaConn:
    """Parsed ``media_conn`` IQ response: auth token, expiry, hosts."""

    auth: str = ""
    expires_at_ms: int = 0
    hosts: tuple[WaMediaConnHost, ...] = ()


@dataclass(frozen=True, slots=True)
class WaMediaTransferClientOptions:
    """Tuning for :class:`WaMediaTransferClient` (mirrors the TS options)."""

    logger: Logger | None = None
    default_hosts: tuple[str, ...] | None = None
    default_timeout_ms: int | None = None
    default_max_read_bytes: int | None = None
    default_headers: dict[str, str] | None = None
    # Accepted for shape compatibility with the TS options; the Python
    # transport is stdlib ``http.client`` and carries no agent concept.
    default_upload_agent: Any | None = None
    default_download_agent: Any | None = None
    skip_mac_verification: bool = False


@dataclass(frozen=True, slots=True)
class WaMediaDerivedKeys:
    """Per-type AES IV, AES key and MAC key derived from a media key."""

    iv: bytes = b""
    enc_key: bytes = b""
    mac_key: bytes = b""


@dataclass(frozen=True, slots=True)
class WaMediaEncryptionResult:
    """Ciphertext plus hashes/sidecars of an in-memory encryption."""

    ciphertext_hmac: bytes = b""
    file_sha256: bytes = b""
    file_enc_sha256: bytes = b""
    streaming_sidecar: bytes | None = None
    first_frame_sidecar: bytes | None = None


@dataclass(frozen=True, slots=True)
class WaMediaDecryptionResult:
    """Plaintext plus verified hashes of an in-memory decryption."""

    plaintext: bytes = b""
    file_sha256: bytes = b""
    file_enc_sha256: bytes = b""


@dataclass(frozen=True, slots=True)
class WaMediaReadableEncryptionMetadata:
    """Hashes/sidecars resolved after an encrypted stream ends."""

    file_sha256: bytes = b""
    file_enc_sha256: bytes = b""
    plaintext_length: int = 0
    streaming_sidecar: bytes | None = None
    first_frame_sidecar: bytes | None = None


@dataclass(frozen=True, slots=True)
class WaMediaReadableEncryptionResult:
    """Encrypted byte stream plus a metadata awaitable for its tail."""

    encrypted: AsyncIterator[bytes]
    metadata: Awaitable[WaMediaReadableEncryptionMetadata]


@dataclass(frozen=True, slots=True)
class WaMediaReadableDecryptionResult:
    """Plaintext byte stream plus a metadata awaitable for its tail."""

    plaintext: AsyncIterator[bytes]
    metadata: Awaitable[WaMediaReadableDecryptionResultMetadata]


@dataclass(frozen=True, slots=True)
class WaMediaReadableDecryptionResultMetadata:
    """Hashes resolved after a decrypted stream ends (verified)."""

    file_sha256: bytes = b""
    file_enc_sha256: bytes = b""


@dataclass(frozen=True, slots=True)
class WaMediaFileEncryptionResult:
    """Temp-file encryption: path/size plus the stream metadata."""

    file_path: str = ""
    file_size: int = 0
    file_sha256: bytes = b""
    file_enc_sha256: bytes = b""
    plaintext_length: int = 0
    streaming_sidecar: bytes | None = None
    first_frame_sidecar: bytes | None = None


@dataclass(frozen=True, slots=True)
class WaMediaDecryptReadableOptions:
    """Key plus expected hashes for a streaming decryption."""

    media_type: str = ""
    media_key: bytes = b""
    expected_file_sha256: bytes | None = None
    expected_file_enc_sha256: bytes | None = None
    skip_mac_verification: bool = False


__all__ = [
    "MediaCryptoType",
    "MediaKind",
    "WaMediaConn",
    "WaMediaConnHost",
    "WaMediaDecryptionResult",
    "WaMediaDecryptReadableOptions",
    "WaMediaDerivedKeys",
    "WaMediaEncryptionResult",
    "WaMediaFileEncryptionResult",
    "WaMediaReadableDecryptionResult",
    "WaMediaReadableDecryptionResultMetadata",
    "WaMediaReadableEncryptionMetadata",
    "WaMediaReadableEncryptionResult",
    "WaMediaTransferClientOptions",
]
