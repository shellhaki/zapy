"""Newsletter content building (mirrors ``src/client/newsletter/content.ts``).

The oracle builds ``Proto.Message`` protobufs through the message layer. That
layer's send-content union belongs to another worker, so this module accepts
the seam types below and encodes through an injected ``encode_message``
callable (tests inject a JSON encoder; production wiring passes the real
dict-to-proto encoder when the message layer exposes one):

- ``str`` — plain conversation text (link-preview hook optional);
- :class:`WaNewsletterTextInput` — text with an explicit shape;
- :class:`WaNewsletterMediaInput` — one media upload + proto envelope;
- ``bytes`` — pre-encoded plaintext, classified by the explicit ``kind`` /
  ``media_type`` arguments.
"""

from __future__ import annotations

import base64
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, BinaryIO, Literal, Protocol

from zapy._crypto.core.primitives import sha256
from zapy._infra.log import Logger
from zapy._util.primitives import to_error

WaNewsletterUploadMedia = bytes | str | BinaryIO

WaNewsletterMediaKind = Literal[
    "image",
    "video",
    "audio",
    "document",
    "sticker",
    "sticker-pack",
    "gif",
    "ptt",
    "ptv",
    "thumbnail-link",
]

# Mirrors ``NEWSLETTER_MEDIA_UPLOAD_PATHS`` (``src/media/constants.ts``).
NEWSLETTER_MEDIA_UPLOAD_PATHS: dict[str, str] = {
    "image": "/newsletter/newsletter-image",
    "video": "/newsletter/newsletter-video",
    "audio": "/newsletter/newsletter-audio",
    "document": "/newsletter/newsletter-document",
    "sticker": "/newsletter/newsletter-sticker",
    "sticker-pack": "/newsletter/newsletter-sticker-pack",
    "gif": "/newsletter/newsletter-gif",
    "ptt": "/newsletter/newsletter-ptt",
    "ptv": "/newsletter/newsletter-ptv",
    "thumbnail-link": "/newsletter/newsletter-thumbnail-link",
}

# Encoded media types a channel publish accepts; anything else ships as text.
NEWSLETTER_MEDIA_TYPES: frozenset[str] = frozenset(
    {
        "audio",
        "document",
        "gif",
        "image",
        "ptt",
        "ptv",
        "sticker",
        "sticker-pack",
        "url",
        "vcard",
        "video",
    }
)


@dataclass(frozen=True, slots=True)
class WaMediaHost:
    """One media-conn host entry."""

    hostname: str
    is_fallback: bool = False


@dataclass(frozen=True, slots=True)
class WaMediaConn:
    """Minimal media-connector credentials (mirrors ``WaMediaConn``)."""

    auth: str
    hosts: tuple[WaMediaHost, ...]


class WaMediaTransfer(Protocol):
    """Plaintext upload leg (mirrors the used part of ``WaMediaTransferClient``)."""

    async def upload_stream(
        self,
        *,
        url: str,
        body: bytes | BinaryIO,
        content_length: int,
        content_type: str | None = None,
    ) -> Any: ...

    async def read_response_bytes(self, response: Any) -> bytes: ...


@dataclass(frozen=True, slots=True)
class WaNewsletterUploadInput:
    """Newsletter media upload input."""

    media_kind: str
    media: WaNewsletterUploadMedia
    mimetype: str
    media_conn: WaMediaConn


@dataclass(frozen=True, slots=True)
class WaNewsletterUploadResult:
    """Newsletter media upload result."""

    url: str
    direct_path: str
    file_sha256: bytes
    file_length: int
    media_id: str
    handle: str | None = None
    metadata_url: str | None = None
    thumbnail_direct_path: str | None = None
    thumbnail_sha256: bytes | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterTextInput:
    """Explicit text content."""

    text: str


@dataclass(frozen=True, slots=True)
class WaNewsletterMediaInput:
    """Media content: uploaded first, then wrapped in a proto envelope."""

    media_kind: str
    media: WaNewsletterUploadMedia
    mimetype: str | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterBuiltContent:
    """Built plaintext ready for dispatch."""

    kind: str
    plaintext: bytes
    media_type: str | None
    upload: WaNewsletterUploadResult | None


@dataclass(frozen=True, slots=True)
class BuildNewsletterContentOptions:
    """Content-builder dependencies."""

    logger: Logger
    encode_message: Callable[[dict[str, Any]], bytes]
    media_transfer: WaMediaTransfer | None = None
    get_media_conn: Callable[[], Awaitable[WaMediaConn]] | None = None
    link_preview_resolver: (
        Callable[[str], Awaitable[tuple[bytes, str | None] | None]] | None
    ) = None


def select_media_upload_host(media_conn: WaMediaConn) -> str:
    """Pick the first non-fallback upload host (mirrors ``selectMediaUploadHost``)."""
    for host in media_conn.hosts:
        if not host.is_fallback:
            return host.hostname
    if not media_conn.hosts:
        raise ValueError("media conn has no upload hosts")
    return media_conn.hosts[0].hostname


def build_media_upload_url(
    host: str, path: str, auth: str, file_sha256: bytes, media_id: str | None = None
) -> str:
    """Build the plaintext upload URL (mirrors ``buildMediaUploadUrl``)."""
    import urllib.parse

    hash_token = base64.urlsafe_b64encode(bytes(file_sha256)).decode("ascii")
    base = (
        f"https://{host}{path}/{hash_token}"
        f"?auth={urllib.parse.quote(auth, safe='')}"
        f"&token={urllib.parse.quote(hash_token, safe='')}"
    )
    return base if media_id is None else f"{base}&media_id={media_id}"


def assert_media_upload_status(status: int, label: str) -> None:
    """Throw unless the upload status is 2xx (mirrors ``assertMediaUploadStatus``)."""
    if status < 200 or status >= 300:
        raise ValueError(f"{label} failed with status {status}")


def parse_media_upload_json_body(body: bytes, label: str) -> Any:
    """Parse an upload JSON body (mirrors ``parseMediaUploadJsonBody``)."""
    import json

    try:
        return json.loads(bytes(body).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError(f"{label} returned invalid json: {to_error(error)}") from error


async def _read_upload_source(media: WaNewsletterUploadMedia) -> tuple[bytes, int]:
    if isinstance(media, (bytes, bytearray)):
        raw = bytes(media)
        return raw, len(raw)
    if isinstance(media, str):
        with open(media, "rb") as handle:
            raw = handle.read()
        return raw, len(raw)
    chunks: list[bytes] = []
    while True:
        chunk = media.read(65536)
        if not chunk:
            break
        chunks.append(bytes(chunk))
    raw = b"".join(chunks)
    return raw, len(raw)


async def upload_newsletter_media(
    options: BuildNewsletterContentOptions,
    input: WaNewsletterUploadInput,
) -> WaNewsletterUploadResult:
    """Upload newsletter media as plaintext (mirrors ``uploadNewsletterMedia``)."""
    if options.media_transfer is None:
        raise ValueError("newsletter media upload requires media_transfer")
    body, byte_length = await _read_upload_source(input.media)
    file_digest = sha256(body)
    host = select_media_upload_host(input.media_conn)
    import random

    media_id = str(random.randint(0, 281_474_976_710_655))
    url = build_media_upload_url(
        host,
        NEWSLETTER_MEDIA_UPLOAD_PATHS.get(
            input.media_kind, "/newsletter/newsletter-image"
        ),
        input.media_conn.auth,
        file_digest,
        media_id,
    )
    options.logger.debug(
        "sending newsletter media upload",
        {"host": host, "size": byte_length},
    )
    response = await options.media_transfer.upload_stream(
        url=url,
        body=body,
        content_length=byte_length,
        content_type=input.mimetype,
    )
    status = getattr(response, "status", 200)
    assert_media_upload_status(int(status), "newsletter media upload")
    parsed = parse_media_upload_json_body(
        await options.media_transfer.read_response_bytes(response),
        "newsletter media upload",
    )
    if not isinstance(parsed, dict):
        raise ValueError("newsletter media upload response missing url/direct_path")
    url_raw: Any = parsed.get("url")
    direct_path_raw: Any = parsed.get("direct_path")
    if (
        not isinstance(url_raw, str)
        or not url_raw
        or not isinstance(direct_path_raw, str)
        or not direct_path_raw
    ):
        raise ValueError("newsletter media upload response missing url/direct_path")
    url = url_raw
    direct_path = direct_path_raw
    thumbnail_info: dict[str, Any] = parsed.get("thumbnail_info") or {}
    thumbnail_sha256_raw = thumbnail_info.get("thumbnail_sha256")
    handle = parsed.get("handle")
    metadata_url = parsed.get("metadata_url")
    thumbnail_direct_path = thumbnail_info.get("thumbnail_direct_path")
    return WaNewsletterUploadResult(
        url=url,
        direct_path=direct_path,
        handle=handle if isinstance(handle, str) else None,
        metadata_url=metadata_url if isinstance(metadata_url, str) else None,
        thumbnail_direct_path=thumbnail_direct_path
        if isinstance(thumbnail_direct_path, str)
        else None,
        thumbnail_sha256=base64.b64decode(thumbnail_sha256_raw)
        if isinstance(thumbnail_sha256_raw, str) and thumbnail_sha256_raw
        else None,
        file_sha256=file_digest,
        file_length=byte_length,
        media_id=media_id,
    )


async def _resolve_text_link_preview(
    options: BuildNewsletterContentOptions, text: str
) -> tuple[bytes, str | None] | None:
    if options.link_preview_resolver is None:
        return None
    try:
        return await options.link_preview_resolver(text)
    except Exception as error:
        options.logger.warn(
            "link preview resolver failed, sending plain text",
            {"message": str(to_error(error))},
        )
        return None


def _encode_text(options: BuildNewsletterContentOptions, text: str) -> bytes:
    return options.encode_message({"conversation": text})


async def build_newsletter_message_content(
    options: BuildNewsletterContentOptions,
    content: str
    | bytes
    | WaNewsletterTextInput
    | WaNewsletterMediaInput
    | dict[str, Any],
    *,
    kind: str = "text",
    media_type: str | None = None,
) -> WaNewsletterBuiltContent:
    """Build newsletter plaintext (mirrors ``buildNewsletterMessageContent``).

    ``dict`` content holds the raw proto-shaped envelope and is encoded as-is;
    addon/update envelopes are rejected exactly like the oracle rejects typed
    addon content.
    """
    if isinstance(content, str):
        preview = await _resolve_text_link_preview(options, content)
        if preview is not None:
            plaintext, resolved_media_type = preview
            return WaNewsletterBuiltContent(
                kind="media" if resolved_media_type else "text",
                plaintext=plaintext,
                media_type=resolved_media_type,
                upload=None,
            )
        return WaNewsletterBuiltContent(
            kind="text",
            plaintext=_encode_text(options, content),
            media_type=None,
            upload=None,
        )

    if isinstance(content, WaNewsletterTextInput):
        preview = await _resolve_text_link_preview(options, content.text)
        if preview is not None:
            plaintext, resolved_media_type = preview
            return WaNewsletterBuiltContent(
                kind="media" if resolved_media_type else "text",
                plaintext=plaintext,
                media_type=resolved_media_type,
                upload=None,
            )
        return WaNewsletterBuiltContent(
            kind="text",
            plaintext=_encode_text(options, content.text),
            media_type=None,
            upload=None,
        )

    if isinstance(content, WaNewsletterMediaInput):
        if options.media_transfer is None or options.get_media_conn is None:
            raise ValueError(
                "newsletter media send requires mediaTransfer "
                "and getMediaConn dependencies"
            )
        media_conn = await options.get_media_conn()
        mimetype = content.mimetype or (
            "image/webp" if content.media_kind == "sticker" else None
        )
        if not mimetype:
            raise ValueError(
                "newsletter media send requires explicit mimetype "
                f"for {content.media_kind} content"
            )
        upload = await upload_newsletter_media(
            options,
            WaNewsletterUploadInput(
                media_kind=content.media_kind,
                media=content.media,
                mimetype=mimetype,
                media_conn=media_conn,
            ),
        )
        envelope = _media_envelope(content.media_kind, upload, mimetype)
        return WaNewsletterBuiltContent(
            kind="media",
            plaintext=options.encode_message(envelope),
            media_type=content.media_kind,
            upload=upload,
        )

    if isinstance(content, (bytes, bytearray)):
        raw = bytes(content)
        picked = media_type if media_type in NEWSLETTER_MEDIA_TYPES else None
        return WaNewsletterBuiltContent(
            kind="media" if picked else kind,
            plaintext=raw,
            media_type=picked,
            upload=None,
        )

    if isinstance(content, dict):
        _reject_addon_envelope(content)
        return WaNewsletterBuiltContent(
            kind="text",
            plaintext=options.encode_message(content),
            media_type=None,
            upload=None,
        )

    raise ValueError(f"newsletter sends do not accept {type(content).__name__} content")


def _media_envelope(
    media_kind: str, upload: WaNewsletterUploadResult, mimetype: str
) -> dict[str, Any]:
    common: dict[str, Any] = {
        "url": upload.url,
        "directPath": upload.direct_path,
        "mimetype": mimetype,
        "fileSha256": upload.file_sha256,
        "fileLength": upload.file_length,
    }
    if media_kind == "image":
        return {"imageMessage": common}
    if media_kind == "video":
        return {"videoMessage": common}
    if media_kind == "ptv":
        return {"ptvMessage": common}
    if media_kind == "audio":
        return {"audioMessage": common}
    if media_kind == "document":
        return {"documentMessage": common}
    if media_kind == "sticker":
        return {"stickerMessage": common}
    return {"documentMessage": common}


def _reject_addon_envelope(envelope: dict[str, Any]) -> None:
    inner = envelope
    for wrapper in (
        "ephemeralMessage",
        "viewOnceMessage",
        "documentWithCaptionMessage",
    ):
        nested = inner.get(wrapper)
        if isinstance(nested, dict) and isinstance(nested.get("message"), dict):
            inner = nested["message"]
            break
    if (
        inner.get("reactionMessage") is not None
        or inner.get("pollUpdateMessage") is not None
        or inner.get("pinInChatMessage") is not None
        or inner.get("keepInChatMessage") is not None
    ):
        raise ValueError(
            "newsletter sends do not accept addon/update protobuf payloads; "
            "use the newsletter helpers instead"
        )
    protocol = inner.get("protocolMessage")
    if isinstance(protocol, dict) and protocol.get("type") == "REVOKE":
        raise ValueError(
            "newsletter sends do not accept addon/update protobuf payloads; "
            "use the newsletter helpers instead"
        )


__all__: list[str] = [
    "NEWSLETTER_MEDIA_TYPES",
    "NEWSLETTER_MEDIA_UPLOAD_PATHS",
    "BuildNewsletterContentOptions",
    "WaMediaConn",
    "WaMediaHost",
    "WaMediaTransfer",
    "WaNewsletterBuiltContent",
    "WaNewsletterMediaInput",
    "WaNewsletterMediaKind",
    "WaNewsletterTextInput",
    "WaNewsletterUploadInput",
    "WaNewsletterUploadMedia",
    "WaNewsletterUploadResult",
    "assert_media_upload_status",
    "build_media_upload_url",
    "build_newsletter_message_content",
    "parse_media_upload_json_body",
    "select_media_upload_host",
    "upload_newsletter_media",
]
