"""Link-preview resolution for outgoing text (mirrors ``link-preview.ts``).

TEMPORARY (sibling layers not yet ported): :func:`find_first_link` is a verbatim
port of ``src/message/addons/link-preview/detect.ts``. The bytes-inline path
and the override/disabled control flow are fully ported.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, BinaryIO, Literal
from urllib.parse import urlparse

from zapy._infra.log import Logger
from zapy._media.constants import MEDIA_UPLOAD_PATHS, NEWSLETTER_MEDIA_UPLOAD_PATHS
from zapy._media.crypto.crypto import WaMediaCrypto
from zapy._message.messaging import ServerClock
from zapy._util.primitives import to_error


def _client_media() -> Any:
    """Lazily load :mod:`zapy._client.media` (breaks the client import cycle)."""
    from zapy._client import media as client_media

    return client_media


INLINE_THUMBNAIL_MAX_BYTES: int = 64 * 1024

WaLinkPreviewSurface = Literal["chat", "newsletter"]

_URL_RE: re.Pattern[str] = re.compile(r"\bhttps?://\S+", re.IGNORECASE)
_TRAILING_PUNCT: str = ".,;:!?'\"»›>"
_WRAPPER_PAIRS: dict[str, str] = {")": "(", "]": "[", "}": "{"}

# Verbatim ``proto.Message.ExtendedTextMessage.PreviewType`` rows used here.
PREVIEW_TYPE_NONE: int = 0


@dataclass(frozen=True, slots=True)
class WaLinkPreviewThumbnailBytes:
    """In-memory HQ thumbnail candidate for a link preview."""

    data: bytes = b""
    width: int | None = None
    height: int | None = None


@dataclass(frozen=True, slots=True)
class WaLinkPreviewThumbnailStream:
    """Streaming HQ thumbnail candidate for a link preview."""

    stream: BinaryIO | None = None
    content_length: int = 0
    width: int | None = None
    height: int | None = None


@dataclass(frozen=True, slots=True)
class WaLinkPreviewOverride:
    """Caller-provided preview fields, skipping the fetch (``linkPreview`` object)."""

    matched_text: str | None = None
    title: str | None = None
    description: str | None = None
    preview_type: int | None = None
    thumbnail_bytes: bytes | None = None
    thumbnail_width: int | None = None
    thumbnail_height: int | None = None


@dataclass(frozen=True, slots=True)
class WaLinkPreviewResolved:
    """Fetched (or overridden) preview for one detected link."""

    matched_text: str = ""
    preview_type: int = PREVIEW_TYPE_NONE
    title: str | None = None
    description: str | None = None
    thumbnail_bytes: bytes | None = None
    thumbnail_width: int | None = None
    thumbnail_height: int | None = None


@dataclass(frozen=True, slots=True)
class WaLinkPreviewFetchInput:
    """Input handed to the preview fetcher for one detected link."""

    url: str = ""
    matched_text: str = ""
    logger: Logger | None = None


WaLinkPreviewFetchFn = Callable[[WaLinkPreviewFetchInput], Awaitable[Any]]


@dataclass(frozen=True, slots=True)
class WaLinkPreviewOptions:
    """Global link-preview knobs (``enabled`` defaults on, HQ upload defaults on)."""

    enabled: bool | None = None
    upload_hq_thumbnail: bool | None = None


@dataclass(frozen=True, slots=True)
class ResolveLinkPreviewDeps:
    """Hooks :func:`resolve_link_preview` needs (transfer/conn are ``Any``)."""

    logger: Logger
    media_transfer: Any = None
    get_media_conn: Callable[[], Awaitable[Any]] | None = None
    fetcher: WaLinkPreviewFetchFn | None = None
    options: WaLinkPreviewOptions = field(default_factory=WaLinkPreviewOptions)
    server_clock: ServerClock | None = None
    surface: WaLinkPreviewSurface = "chat"


@dataclass(frozen=True, slots=True)
class ResolvedLinkPreviewResult:
    """Fetched preview plus the thumbnail fields to merge into the message."""

    resolved: WaLinkPreviewResolved = field(default_factory=WaLinkPreviewResolved)
    thumbnail_fields: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class WaDetectedLink:
    """First link-like URL found in an outgoing text plus its matched text."""

    matched_text: str = ""
    url: str = ""


def _count_char(value: str, char: str) -> int:
    count = 0
    for current in value:
        if current == char:
            count += 1
    return count


def _strip_trailing(raw: str) -> str:
    candidate = raw
    while len(candidate) > 0:
        last = candidate[-1]
        if last in _TRAILING_PUNCT:
            candidate = candidate[:-1]
            continue
        opener = _WRAPPER_PAIRS.get(last)
        if opener is None:
            break
        if _count_char(candidate, last) > _count_char(candidate, opener):
            candidate = candidate[:-1]
            continue
        break
    return candidate


def find_first_link(text: str) -> WaDetectedLink | None:
    """Return the first ``http(s)`` URL in ``text`` (verbatim ``detect.ts``)."""
    match = _URL_RE.search(text)
    if match is None:
        return None
    raw = _strip_trailing(match.group(0))
    if len(raw) == 0:
        return None
    try:
        parsed = urlparse(raw)
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    return WaDetectedLink(matched_text=raw, url=raw)


def _thumbnail_fields_for(
    data: bytes, width: int | None, height: int | None
) -> dict[str, Any]:
    fields: dict[str, Any] = {"jpegThumbnail": bytes(data)}
    if width is not None:
        fields["thumbnailWidth"] = width
    if height is not None:
        fields["thumbnailHeight"] = height
    return fields


async def resolve_link_preview(
    text: str,
    per_message: bool | WaLinkPreviewOverride | None,
    deps: ResolveLinkPreviewDeps,
) -> ResolvedLinkPreviewResult | None:
    """Resolve a preview for ``text``; ``None`` when disabled or link-less."""
    if per_message is False:
        return None
    global_enabled = deps.options.enabled
    if global_enabled is False and per_message is None:
        return None

    resolved: WaLinkPreviewResolved | None
    if isinstance(per_message, WaLinkPreviewOverride):
        resolved = _apply_override(text, per_message)
        if resolved is None:
            return None
    else:
        detected = find_first_link(text)
        if detected is None:
            return None
        if deps.fetcher is None:
            raise ValueError("link preview fetch requires a fetcher")
        fetched = await deps.fetcher(
            WaLinkPreviewFetchInput(
                url=detected.url,
                matched_text=detected.matched_text,
                logger=deps.logger,
            )
        )
        resolved = _coerce_resolved(fetched)
        if resolved is None:
            return None

    thumbnail_fields = await _resolve_thumbnail_fields(deps, resolved)
    return ResolvedLinkPreviewResult(
        resolved=resolved, thumbnail_fields=thumbnail_fields
    )


def _apply_override(
    text: str, override: WaLinkPreviewOverride
) -> WaLinkPreviewResolved | None:
    detected = find_first_link(text)
    matched_text = (
        override.matched_text
        if override.matched_text is not None
        else (detected.matched_text if detected is not None else None)
    )
    if matched_text is None or len(matched_text) == 0:
        return None
    return WaLinkPreviewResolved(
        matched_text=matched_text,
        preview_type=override.preview_type
        if override.preview_type is not None
        else PREVIEW_TYPE_NONE,
        title=override.title,
        description=override.description,
        thumbnail_bytes=override.thumbnail_bytes,
        thumbnail_width=override.thumbnail_width,
        thumbnail_height=override.thumbnail_height,
    )


def _coerce_resolved(fetched: Any) -> WaLinkPreviewResolved | None:
    if fetched is None:
        return None
    if isinstance(fetched, WaLinkPreviewResolved):
        return fetched
    if isinstance(fetched, Mapping):
        thumbnail = fetched.get("thumbnail")
        thumbnail_bytes: bytes | None = None
        thumbnail_width: int | None = None
        thumbnail_height: int | None = None
        if isinstance(thumbnail, Mapping):
            raw_bytes = thumbnail.get("bytes")
            thumbnail_bytes = bytes(raw_bytes) if raw_bytes is not None else None
            width = thumbnail.get("width")
            height = thumbnail.get("height")
            thumbnail_width = int(width) if width is not None else None
            thumbnail_height = int(height) if height is not None else None
        return WaLinkPreviewResolved(
            matched_text=str(fetched.get("matchedText", "")),
            preview_type=int(fetched.get("previewType", PREVIEW_TYPE_NONE)),
            title=fetched.get("title"),
            description=fetched.get("description"),
            thumbnail_bytes=thumbnail_bytes,
            thumbnail_width=thumbnail_width,
            thumbnail_height=thumbnail_height,
        )
    raise ValueError("link preview fetcher returned an unsupported value")


async def _resolve_thumbnail_fields(
    deps: ResolveLinkPreviewDeps, resolved: WaLinkPreviewResolved
) -> dict[str, Any]:
    if resolved.thumbnail_bytes is None:
        return {}
    data = resolved.thumbnail_bytes
    inline_fields = (
        _thumbnail_fields_for(data, resolved.thumbnail_width, resolved.thumbnail_height)
        if len(data) <= INLINE_THUMBNAIL_MAX_BYTES
        else {}
    )
    if deps.options.upload_hq_thumbnail is False:
        return inline_fields
    try:
        hq_fields = await _upload_hq_from_bytes(deps, resolved)
        return {**inline_fields, **hq_fields}
    except NotImplementedError:
        # Unported HQ upload must stay loud: swallowing it here would silently
        # downgrade every preview to inline thumbnails forever.
        raise
    except Exception as error:  # noqa: BLE001 - thumbnail upload must not fail sends
        converted = to_error(error)
        deps.logger.warn(
            "link preview thumbnail upload failed",
            {"message": converted.args[0] if converted.args else str(converted)},
        )
        return inline_fields


def _link_preview_conn_auth(media_conn: Any) -> str:
    if isinstance(media_conn, Mapping):
        auth = media_conn.get("auth", "")
    else:
        auth = getattr(media_conn, "auth", "")
    return str(auth) if isinstance(auth, str) else ""


async def _dispatch_hq_upload(
    deps: ResolveLinkPreviewDeps,
    body: bytes,
    content_length: int,
    file_enc_sha256: bytes,
) -> str:
    """Encrypt-upload a chat-surface HQ thumbnail; returns its direct path."""
    if deps.get_media_conn is None:
        raise ValueError("link preview upload requires get_media_conn")
    media_conn = await deps.get_media_conn()
    client_media = _client_media()
    host = client_media.select_media_upload_host(media_conn)
    upload_url = client_media.build_media_upload_url(
        host,
        MEDIA_UPLOAD_PATHS["thumbnail-link"],
        _link_preview_conn_auth(media_conn),
        file_enc_sha256,
    )
    deps.logger.debug(
        "uploading link preview thumbnail", {"host": host, "size": content_length}
    )
    transfer = deps.media_transfer
    if transfer is None:
        raise ValueError("link preview upload requires media_transfer")
    response = await transfer.upload_stream(
        url=upload_url,
        method="POST",
        body=body,
        content_length=content_length,
        content_type="image/jpeg",
    )
    response_body = await transfer.read_response_bytes(response)
    client_media.assert_media_upload_status(
        int(response.status), "thumbnail-link upload"
    )
    parsed = client_media.parse_media_upload_json_body(
        bytes(response_body), "thumbnail-link upload"
    )
    if not isinstance(parsed, Mapping) or not parsed.get("direct_path"):
        raise ValueError("thumbnail-link upload response missing direct_path")
    return str(parsed["direct_path"])


async def _upload_newsletter_hq(
    deps: ResolveLinkPreviewDeps, data: bytes, resolved: WaLinkPreviewResolved
) -> dict[str, Any]:
    """Upload an HQ thumbnail in the clear (newsletter surface, no media key)."""
    if deps.get_media_conn is None:
        raise ValueError("link preview upload requires get_media_conn")
    media_conn = await deps.get_media_conn()
    client_media = _client_media()
    upload = await client_media.perform_plaintext_media_upload(
        deps.media_transfer,
        media_conn,
        data,
        NEWSLETTER_MEDIA_UPLOAD_PATHS["thumbnail-link"],
        mimetype="image/jpeg",
        log_label="uploading newsletter link preview thumbnail",
        logger=deps.logger,
    )
    client_media.assert_media_upload_status(
        int(upload["status"]), "newsletter thumbnail-link upload"
    )
    parsed = client_media.parse_media_upload_json_body(
        bytes(upload["response_bytes"]), "newsletter thumbnail-link upload"
    )
    if not isinstance(parsed, Mapping) or not parsed.get("direct_path"):
        raise ValueError(
            "newsletter thumbnail-link upload response missing direct_path"
        )
    fields: dict[str, Any] = {
        "thumbnailDirectPath": parsed["direct_path"],
        "thumbnailSha256": bytes(upload["file_sha256"]),
    }
    if resolved.thumbnail_width is not None:
        fields["thumbnailWidth"] = resolved.thumbnail_width
    if resolved.thumbnail_height is not None:
        fields["thumbnailHeight"] = resolved.thumbnail_height
    return fields


async def _upload_hq_from_bytes(
    deps: ResolveLinkPreviewDeps, resolved: WaLinkPreviewResolved
) -> dict[str, Any]:
    """Upload an HQ thumbnail, encrypted on chat surfaces (mirrors TS)."""
    data = bytes(resolved.thumbnail_bytes or b"")
    if deps.surface == "newsletter":
        return await _upload_newsletter_hq(deps, data, resolved)
    media_key = WaMediaCrypto.generate_media_key()
    encrypted = WaMediaCrypto.encrypt_bytes(
        "thumbnail-link", media_key, data, sidecar=False
    )
    direct_path = await _dispatch_hq_upload(
        deps,
        encrypted.ciphertext_hmac,
        len(encrypted.ciphertext_hmac),
        encrypted.file_enc_sha256,
    )
    clock = deps.server_clock
    fields: dict[str, Any] = {
        "thumbnailDirectPath": direct_path,
        "thumbnailSha256": bytes(encrypted.file_sha256),
        "thumbnailEncSha256": bytes(encrypted.file_enc_sha256),
        "mediaKey": bytes(media_key),
        "mediaKeyTimestamp": int(clock.now_seconds()) if clock is not None else 0,
    }
    if resolved.thumbnail_width is not None:
        fields["thumbnailWidth"] = resolved.thumbnail_width
    if resolved.thumbnail_height is not None:
        fields["thumbnailHeight"] = resolved.thumbnail_height
    return fields


__all__ = [
    "INLINE_THUMBNAIL_MAX_BYTES",
    "PREVIEW_TYPE_NONE",
    "ResolveLinkPreviewDeps",
    "ResolvedLinkPreviewResult",
    "WaDetectedLink",
    "WaLinkPreviewFetchFn",
    "WaLinkPreviewFetchInput",
    "WaLinkPreviewOptions",
    "WaLinkPreviewOverride",
    "WaLinkPreviewResolved",
    "WaLinkPreviewSurface",
    "WaLinkPreviewThumbnailBytes",
    "WaLinkPreviewThumbnailStream",
    "find_first_link",
    "resolve_link_preview",
]
