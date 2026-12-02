"""Decrypted media metadata extraction (mirrors media-payload.ts)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from zapy._message.encode.content import MessageDict, unwrap_message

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

_MAX_SAFE_INTEGER = 2**53 - 1


@dataclass(frozen=True, slots=True)
class ResolvedMediaPayload:
    """Download metadata for a media message; binary fields are raw ``bytes``."""

    media_type: MediaCryptoType
    direct_path: str
    media_key: bytes
    file_sha256: bytes | None = None
    file_enc_sha256: bytes | None = None
    mimetype: str | None = None
    file_length: int | None = None


def _to_bytes(value: Any) -> bytes | None:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    return None


def _long_to_number(value: Any) -> int:
    """Coerce a plain int or protobuf ``Long``-like to a safe integer."""
    numeric: Any = value
    if not isinstance(value, (int, float)):
        to_number = getattr(value, "toNumber", None) or getattr(
            value, "to_number", None
        )
        if not callable(to_number):
            raise ValueError(f"invalid long numeric value: {value!r}")
        numeric = to_number()
    if isinstance(numeric, bool):
        raise ValueError(f"invalid long numeric value: {numeric!r}")
    if isinstance(numeric, float):
        if numeric != int(numeric):
            raise ValueError(f"invalid long numeric value: {numeric!r}")
        return int(numeric)
    if not isinstance(numeric, int):
        raise ValueError(f"invalid long numeric value: {numeric!r}")
    if abs(numeric) > _MAX_SAFE_INTEGER:
        raise ValueError(f"invalid long numeric value: {numeric!r}")
    return numeric


def _build_payload(
    media_type: MediaCryptoType, fields: MessageDict
) -> ResolvedMediaPayload | None:
    direct_path = fields.get("directPath")
    if not isinstance(direct_path, str) or direct_path == "":
        return None
    media_key = _to_bytes(fields.get("mediaKey"))
    if media_key is None:
        return None
    mimetype = fields.get("mimetype")
    raw_length = fields.get("fileLength")
    return ResolvedMediaPayload(
        media_type=media_type,
        direct_path=direct_path,
        media_key=media_key,
        file_sha256=_to_bytes(fields.get("fileSha256")),
        file_enc_sha256=_to_bytes(fields.get("fileEncSha256")),
        mimetype=mimetype if isinstance(mimetype, str) else None,
        file_length=_long_to_number(raw_length) if raw_length else None,
    )


def resolve_media_payload(message: MessageDict | None) -> ResolvedMediaPayload | None:
    """Extract downloadable media metadata, unwrapping envelopes first."""
    if message is None:
        return None
    msg = unwrap_message(message)
    image = msg.get("imageMessage")
    if isinstance(image, dict):
        return _build_payload("image", image)
    video = msg.get("videoMessage")
    if isinstance(video, dict):
        return _build_payload("gif" if video.get("gifPlayback") else "video", video)
    audio = msg.get("audioMessage")
    if isinstance(audio, dict):
        return _build_payload("ptt" if audio.get("ptt") else "audio", audio)
    document = msg.get("documentMessage")
    if isinstance(document, dict):
        return _build_payload("document", document)
    sticker = msg.get("stickerMessage")
    if isinstance(sticker, dict):
        return _build_payload("sticker", sticker)
    ptv = msg.get("ptvMessage")
    if isinstance(ptv, dict):
        return _build_payload("ptv", ptv)
    bundle = msg.get("messageHistoryBundle")
    if isinstance(bundle, dict):
        return _build_payload("group-history", bundle)
    return None
