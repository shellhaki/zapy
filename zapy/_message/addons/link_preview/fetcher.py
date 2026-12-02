"""Default link-preview HTTP fetcher (mirrors ``link-preview/fetcher.ts``).

Network I/O is injected through ``LinkPreviewDownloadFn`` (the same shape as
the ``WaShortcakeAssertionSigner`` pattern: a caller-supplied async callable),
so unit tests pass a fake and never touch the network.

# DEVIATION: the TS fetcher drives ``WaMediaTransferClient.downloadStream``
with a proxy agent; here the injected download function owns transport
(retries, proxying, agents), so there is no ``proxy``/``agent`` plumbing and
``Readable`` bodies are ``bytes`` (already in hand) or ``BinaryIO`` streams.
# DEVIATION: ``AbortSignal`` is an opaque pass-through value owned by the
injected transport; this module never interprets it.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, BinaryIO
from urllib.parse import urljoin, urlsplit

from zapy._infra.log import Logger
from zapy._message.addons.link_preview.types import (
    PREVIEW_TYPE_NONE,
    PREVIEW_TYPE_VIDEO,
    WaLinkPreviewFetchInput,
    WaLinkPreviewResolved,
    WaLinkPreviewThumbnailBytes,
    WaLinkPreviewThumbnailInput,
    WaLinkPreviewThumbnailStream,
)
from zapy._util.primitives import parse_optional_int, to_error

_DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
_DEFAULT_TIMEOUT_MS = 3_000
_DEFAULT_HTML_BYTES = 65_536
_DEFAULT_THUMBNAIL_BYTES = 262_144
_INLINE_THUMBNAIL_MAX_BYTES = 64 * 1024
_MAX_REDIRECTS = 5

_PRIVATE_IPV4 = (
    re.compile(r"^127\."),
    re.compile(r"^10\."),
    re.compile(r"^192\.168\."),
    re.compile(r"^172\.(1[6-9]|2\d|3[01])\."),
    re.compile(r"^169\.254\."),
    re.compile(r"^0\."),
)


@dataclass(frozen=True, slots=True)
class LinkPreviewDownloadRequest:
    """What the fetcher asks the injected transport to download."""

    url: str
    headers: Mapping[str, str]
    timeout_ms: float
    signal: Any | None = None


@dataclass(slots=True)
class LinkPreviewDownloadResponse:
    """One HTTP response from the injected transport.

    Header names are lowercased (as delivered by the TS transport). ``body``
    is ``bytes`` when already buffered, a ``BinaryIO`` stream for large
    bodies, or ``None`` when there is no body.
    """

    status: int
    headers: dict[str, str]
    body: bytes | BinaryIO | None


LinkPreviewDownloadFn = Callable[
    [LinkPreviewDownloadRequest], Awaitable[LinkPreviewDownloadResponse]
]
"""Download one URL (cf. ``WaShortcakeAssertionSigner`` for the pattern)."""


@dataclass(frozen=True, slots=True)
class DefaultLinkPreviewFetcherOptions:
    """Construction options (mirrors ``DefaultLinkPreviewFetcherOptions``)."""

    download: LinkPreviewDownloadFn
    user_agent: str | None = None
    fetch_timeout_ms: float | None = None
    max_html_bytes: int | None = None
    max_thumbnail_bytes: int | None = None
    allow_private_hosts: bool | None = None


class DefaultLinkPreviewFetcher:
    """Fetches Open Graph metadata plus the thumbnail image for a URL."""

    def __init__(self, options: DefaultLinkPreviewFetcherOptions) -> None:
        self._download = options.download
        self._user_agent = options.user_agent or _DEFAULT_USER_AGENT
        self._timeout_ms = (
            options.fetch_timeout_ms
            if options.fetch_timeout_ms is not None
            else _DEFAULT_TIMEOUT_MS
        )
        self._max_html_bytes = (
            options.max_html_bytes
            if options.max_html_bytes is not None
            else _DEFAULT_HTML_BYTES
        )
        self._max_thumbnail_bytes = (
            options.max_thumbnail_bytes
            if options.max_thumbnail_bytes is not None
            else _DEFAULT_THUMBNAIL_BYTES
        )
        self._allow_private_hosts = options.allow_private_hosts is True

    async def fetch(
        self, fetch_input: WaLinkPreviewFetchInput
    ) -> WaLinkPreviewResolved | None:
        """Resolve ``fetch_input.url`` to a preview, or ``None`` if blocked."""
        hostname = urlsplit(fetch_input.url).hostname or ""
        if not self._allow_private_hosts and _is_private_host(hostname):
            fetch_input.logger.warn(
                "link preview blocked: private host", {"hostname": hostname}
            )
            return None
        minimal = WaLinkPreviewResolved(
            matched_text=fetch_input.matched_text,
            title=hostname,
            preview_type=PREVIEW_TYPE_NONE,
        )
        try:
            html = await self._fetch_html(fetch_input.url, fetch_input.signal)
        except Exception as error:
            fetch_input.logger.warn(
                "link preview html fetch failed",
                {"url": fetch_input.url, "message": str(to_error(error))},
            )
            return minimal
        if not html:
            return minimal
        parsed = _parse_html_meta(html, fetch_input.url)
        thumbnail: WaLinkPreviewThumbnailInput | None = None
        if parsed.image_url is not None:
            thumbnail = await self._fetch_thumbnail(
                parsed.image_url,
                fetch_input.logger,
                fetch_input.signal,
                width=parsed.image_width,
                height=parsed.image_height,
            )
        return WaLinkPreviewResolved(
            matched_text=fetch_input.matched_text,
            title=parsed.title if parsed.title is not None else hostname,
            preview_type=PREVIEW_TYPE_VIDEO if parsed.has_video else PREVIEW_TYPE_NONE,
            description=parsed.description,
            thumbnail=thumbnail,
        )

    async def _fetch_html(self, url: str, signal: Any | None) -> str:
        result = await self._http_get_with_redirects(
            url,
            accept="text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            timeout_ms=self._timeout_ms,
            max_bytes=self._max_html_bytes,
            signal=signal,
        )
        if result.status < 200 or result.status >= 300:
            raise ValueError(f"http {result.status}")
        if (
            re.search(
                r"text/html|application/xhtml", result.content_type, re.IGNORECASE
            )
            is None
        ):
            return ""
        # HTML truncation is tolerable: the regex meta parser only needs the
        # <head> section, which fits well below maxHtmlBytes for realistic pages.
        return result.body.decode("utf-8", errors="replace")

    async def _fetch_thumbnail(
        self,
        url: str,
        logger: Logger,
        signal: Any | None,
        width: int | None,
        height: int | None,
    ) -> WaLinkPreviewThumbnailInput | None:
        try:
            parsed = urlsplit(url)
        except ValueError:
            return None
        if parsed.scheme not in ("http", "https"):
            return None
        hostname = parsed.hostname or ""
        if not self._allow_private_hosts and _is_private_host(hostname):
            logger.warn(
                "link preview thumbnail blocked: private host", {"hostname": hostname}
            )
            return None
        try:
            result = await self._http_get_stream_with_redirects(
                url,
                accept="image/jpeg,image/*;q=0.8",
                timeout_ms=self._timeout_ms,
                signal=signal,
            )
            if result.status < 200 or result.status >= 300:
                _close_body(result.body)
                return None
            if re.match(r"image/", result.content_type, re.IGNORECASE) is None:
                _close_body(result.body)
                return None
            if result.body is None:
                return None
            if (
                result.content_length is not None
                and result.content_length > self._max_thumbnail_bytes
            ):
                _close_body(result.body)
                return None
            if (
                not isinstance(result.body, bytes)
                and result.content_length is not None
                and result.content_length > _INLINE_THUMBNAIL_MAX_BYTES
            ):
                return WaLinkPreviewThumbnailStream(
                    stream=result.body,
                    content_length=result.content_length,
                    width=width,
                    height=height,
                )
            capped = _read_body_capped(result.body, self._max_thumbnail_bytes)
            if len(capped.data) == 0:
                return None
            # If we capped without knowing the real size, the bytes are an
            # arbitrary prefix of the original image (corrupt JPEG/PNG). Drop it.
            if capped.truncated and result.content_length is None:
                logger.warn(
                    "link preview thumbnail dropped: truncated without content-length",
                    {"url": url},
                )
                return None
            return WaLinkPreviewThumbnailBytes(
                bytes=capped.data, width=width, height=height
            )
        except Exception as error:
            logger.warn(
                "link preview thumbnail fetch failed",
                {
                    "url": url,
                    "message": str(to_error(error)),
                },
            )
            return None

    async def _http_get_with_redirects(
        self,
        url: str,
        accept: str,
        timeout_ms: float,
        max_bytes: int,
        signal: Any | None,
    ) -> _HttpGetResult:
        result = await self._http_get_stream_with_redirects(
            url, accept=accept, timeout_ms=timeout_ms, signal=signal
        )
        capped = _read_body_capped(result.body, max_bytes)
        return _HttpGetResult(
            status=result.status, content_type=result.content_type, body=capped.data
        )

    async def _http_get_stream_with_redirects(
        self,
        url: str,
        accept: str,
        timeout_ms: float,
        signal: Any | None,
    ) -> _HttpGetStreamResult:
        current_url = url
        for _ in range(_MAX_REDIRECTS + 1):
            if not self._allow_private_hosts and _is_private_host(
                urlsplit(current_url).hostname or ""
            ):
                hostname = urlsplit(current_url).hostname
                raise ValueError(f"redirect to private host blocked: {hostname}")
            response = await self._download(
                LinkPreviewDownloadRequest(
                    url=current_url,
                    headers={"user-agent": self._user_agent, "accept": accept},
                    timeout_ms=timeout_ms,
                    signal=signal,
                )
            )
            headers = {name.lower(): value for name, value in response.headers.items()}
            content_type = headers.get("content-type", "")
            if 300 <= response.status < 400:
                location = headers.get("location")
                _close_body(response.body)
                if not location:
                    return _HttpGetStreamResult(
                        status=response.status,
                        content_type=content_type,
                        content_length=None,
                        body=None,
                    )
                try:
                    current_url = urljoin(current_url, location)
                except ValueError:
                    return _HttpGetStreamResult(
                        status=response.status,
                        content_type=content_type,
                        content_length=None,
                        body=None,
                    )
                continue
            content_length = parse_optional_int(headers.get("content-length"))
            return _HttpGetStreamResult(
                status=response.status,
                content_type=content_type,
                content_length=content_length,
                body=response.body,
            )
        raise ValueError(f"too many redirects (>{_MAX_REDIRECTS})")


def create_default_link_preview_fetcher(
    options: DefaultLinkPreviewFetcherOptions,
) -> DefaultLinkPreviewFetcher:
    """Build the default fetcher around the injected ``download`` function."""
    return DefaultLinkPreviewFetcher(options)


@dataclass(frozen=True, slots=True)
class _HttpGetResult:
    status: int
    content_type: str
    body: bytes


@dataclass(frozen=True, slots=True)
class _HttpGetStreamResult:
    status: int
    content_type: str
    content_length: int | None
    body: bytes | BinaryIO | None


@dataclass(frozen=True, slots=True)
class _CappedRead:
    data: bytes
    truncated: bool


@dataclass(frozen=True, slots=True)
class _ParsedMeta:
    title: str | None
    description: str | None
    image_url: str | None
    image_width: int | None
    image_height: int | None
    has_video: bool


def _close_body(body: bytes | BinaryIO | None) -> None:
    """Release a response body (streams only; buffered bytes need nothing)."""
    if body is not None and not isinstance(body, bytes):
        body.close()


def _read_body_capped(body: bytes | BinaryIO | None, max_bytes: int) -> _CappedRead:
    """Buffer at most ``max_bytes``; report whether the body was longer."""
    if body is None:
        return _CappedRead(data=b"", truncated=False)
    if isinstance(body, bytes):
        if len(body) <= max_bytes:
            return _CappedRead(data=body, truncated=False)
        return _CappedRead(data=body[:max_bytes], truncated=True)
    chunks: list[bytes] = []
    total = 0
    truncated = False
    try:
        while True:
            room = max_bytes - total
            if room <= 0:
                truncated = True
                break
            chunk = body.read(min(room, 65_536))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if not truncated and total >= max_bytes and max_bytes > 0:
            if body.read(1):
                truncated = True
    finally:
        body.close()
    return _CappedRead(data=b"".join(chunks), truncated=truncated)


def _parse_html_meta(html: str, base: str) -> _ParsedMeta:
    head = _extract_head_section(html)
    og_title = _extract_meta_content(head, "property", "og:title")
    twitter_title = _extract_meta_content(head, "name", "twitter:title")
    title_tag = _extract_title_tag(head)
    og_desc = _extract_meta_content(head, "property", "og:description")
    twitter_desc = _extract_meta_content(head, "name", "twitter:description")
    meta_desc = _extract_meta_content(head, "name", "description")
    og_image = _extract_meta_content(head, "property", "og:image:secure_url")
    if og_image is None:
        og_image = _extract_meta_content(head, "property", "og:image:url")
    if og_image is None:
        og_image = _extract_meta_content(head, "property", "og:image")
    if og_image is None:
        og_image = _extract_meta_content(head, "name", "twitter:image")
    og_image_width = parse_optional_int(
        _extract_meta_content(head, "property", "og:image:width")
    )
    og_image_height = parse_optional_int(
        _extract_meta_content(head, "property", "og:image:height")
    )
    og_video = _extract_meta_content(head, "property", "og:video:secure_url")
    if og_video is None:
        og_video = _extract_meta_content(head, "property", "og:video:url")
    if og_video is None:
        og_video = _extract_meta_content(head, "property", "og:video")
    title = og_title if og_title is not None else twitter_title
    if title is None:
        title = title_tag
    description = og_desc if og_desc is not None else twitter_desc
    if description is None:
        description = meta_desc
    return _ParsedMeta(
        title=_clean_text(title),
        description=_clean_text(description),
        image_url=_to_absolute_url(og_image, base) if og_image else None,
        image_width=og_image_width,
        image_height=og_image_height,
        has_video=og_video is not None,
    )


def _extract_head_section(html: str) -> str:
    match = re.search(r"</head\s*>", html, re.IGNORECASE)
    if match is None:
        return html
    return html[: match.start()]


def _extract_meta_content(html: str, attr: str, key: str) -> str | None:
    escaped = re.escape(key)
    first = re.compile(
        r"<meta\b[^>]*?\b"
        + attr
        + r"\s*=\s*[\"']"
        + escaped
        + r"[\"'][^>]*?\bcontent\s*=\s*[\"']([^\"']*)[\"']",
        re.IGNORECASE,
    )
    second = re.compile(
        r"<meta\b[^>]*?\bcontent\s*=\s*[\"']([^\"']*)[\"'][^>]*?\b"
        + attr
        + r"\s*=\s*[\"']"
        + escaped
        + r"[\"']",
        re.IGNORECASE,
    )
    match = first.search(html)
    if match is None:
        match = second.search(html)
    return match.group(1) if match is not None else None


def _extract_title_tag(html: str) -> str | None:
    match = re.search(r"<title[^>]*>([\s\S]*?)</title>", html, re.IGNORECASE)
    return match.group(1) if match is not None else None


def _clean_text(value: str | None) -> str | None:
    if value is None:
        return None
    decoded = _decode_html_entities(re.sub(r"\s+", " ", value).strip())
    return decoded if decoded else None


def _decode_html_entities(value: str) -> str:
    text = (
        value.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", '"')
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
    )
    text = _DECIMAL_ENTITY_RE.sub(_decode_decimal_entity, text)
    text = _HEX_ENTITY_RE.sub(_decode_hex_entity, text)
    return text.replace("&amp;", "&")


_DECIMAL_ENTITY_RE = re.compile(r"&#(\d+);")
_HEX_ENTITY_RE = re.compile(r"&#x([0-9a-f]+);", re.IGNORECASE)


def _decode_decimal_entity(match: re.Match[str]) -> str:
    return _safe_code_point(int(match.group(1), 10))


def _decode_hex_entity(match: re.Match[str]) -> str:
    return _safe_code_point(int(match.group(1), 16))


def _safe_code_point(code_point: int) -> str:
    if code_point < 0 or code_point > 0x10FFFF:
        return ""
    return chr(code_point)


def _to_absolute_url(raw: str, base: str) -> str | None:
    try:
        return urljoin(base, raw)
    except ValueError:
        return None


def _is_private_host(hostname: str) -> bool:
    lower = hostname.lower()
    # RFC 6761 section 6.3: any name in the .localhost domain resolves to loopback.
    if lower == "localhost" or lower.endswith(".localhost"):
        return True
    # urlsplit strips brackets for IPv6, but tolerate either form.
    bare = lower[1:-1] if lower.startswith("[") and lower.endswith("]") else lower
    if bare in ("::1", "0:0:0:0:0:0:0:1", "::"):
        return True
    if bare.startswith("::ffff:"):
        return _is_private_host(bare[len("::ffff:") :])
    if any(pattern.match(bare) is not None for pattern in _PRIVATE_IPV4):
        return True
    # IPv6: presence of ':' indicates an address. Match link-local (fe80::/10)
    # and unique-local (fc00::/7) prefixes.
    if ":" in bare:
        if bare.startswith("fc") or bare.startswith("fd"):
            return True
        if (
            bare.startswith("fe8")
            or bare.startswith("fe9")
            or bare.startswith("fea")
            or bare.startswith("feb")
        ):
            return True
    return False
