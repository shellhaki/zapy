"""Port of ``src/message/addons/link-preview/__tests__/fetcher.test.ts``.

Network I/O is injected through a fake ``LinkPreviewDownloadFn``; no test
touches the network.
"""

from __future__ import annotations

import io
from collections.abc import Callable
from dataclasses import dataclass
from typing import BinaryIO
from urllib.parse import urlsplit

from zapy._infra.log import create_noop_logger
from zapy._message.addons.link_preview.fetcher import (
    DefaultLinkPreviewFetcher,
    DefaultLinkPreviewFetcherOptions,
    LinkPreviewDownloadFn,
    LinkPreviewDownloadRequest,
    LinkPreviewDownloadResponse,
    create_default_link_preview_fetcher,
)
from zapy._message.addons.link_preview.types import (
    PREVIEW_TYPE_NONE,
    PREVIEW_TYPE_VIDEO,
    WaLinkPreviewFetchInput,
    WaLinkPreviewThumbnailBytes,
    WaLinkPreviewThumbnailStream,
)


@dataclass(frozen=True, slots=True)
class _FakeRoute:
    status: int
    headers: dict[str, str] | None = None
    body: bytes | str | BinaryIO | None = None


_FakeHandler = Callable[[str], _FakeRoute]


def _make_fake_download(handler: _FakeHandler) -> LinkPreviewDownloadFn:
    async def download(
        request: LinkPreviewDownloadRequest,
    ) -> LinkPreviewDownloadResponse:
        route = handler(request.url)
        body = route.body
        payload: bytes | BinaryIO | None
        if isinstance(body, str):
            payload = body.encode("utf-8")
        else:
            payload = body
        return LinkPreviewDownloadResponse(
            status=route.status,
            headers={
                name.lower(): value for name, value in (route.headers or {}).items()
            },
            body=payload,
        )

    return download


def _make_fetcher(
    handler: _FakeHandler,
    *,
    allow_private_hosts: bool | None = None,
    max_html_bytes: int | None = None,
    max_thumbnail_bytes: int | None = None,
) -> DefaultLinkPreviewFetcher:
    return create_default_link_preview_fetcher(
        DefaultLinkPreviewFetcherOptions(
            download=_make_fake_download(handler),
            allow_private_hosts=allow_private_hosts,
            max_html_bytes=max_html_bytes,
            max_thumbnail_bytes=max_thumbnail_bytes,
        )
    )


def _fetch_input(url: str, matched_text: str | None = None) -> WaLinkPreviewFetchInput:
    return WaLinkPreviewFetchInput(
        url=url,
        matched_text=matched_text if matched_text is not None else url,
        logger=create_noop_logger(),
    )


_FULL_HTML = """<!doctype html>
<html><head>
<title>Title Tag</title>
<meta property="og:title" content="OG Title">
<meta property="og:description" content="OG Description">
<meta property="og:image" content="https://cdn.example.com/img.jpg">
</head><body>...</body></html>"""


async def test_fetcher_parses_og_tags_and_fetches_thumbnail() -> None:
    image_bytes = bytes([1, 2, 3, 4])

    def handler(url: str) -> _FakeRoute:
        if urlsplit(url).hostname == "example.com":
            return _FakeRoute(
                status=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body=_FULL_HTML,
            )
        if urlsplit(url).hostname == "cdn.example.com":
            return _FakeRoute(
                status=200, headers={"content-type": "image/jpeg"}, body=image_bytes
            )
        return _FakeRoute(status=404)

    fetcher = _make_fetcher(handler)
    result = await fetcher.fetch(_fetch_input("https://example.com"))
    assert result is not None
    assert result.title == "OG Title"
    assert result.description == "OG Description"
    assert result.preview_type == PREVIEW_TYPE_NONE
    assert result.matched_text == "https://example.com"
    assert isinstance(result.thumbnail, WaLinkPreviewThumbnailBytes)
    assert len(result.thumbnail.bytes) == 4


async def test_fetcher_returns_minimal_preview_on_http_error() -> None:
    fetcher = _make_fetcher(lambda url: _FakeRoute(status=500))
    result = await fetcher.fetch(_fetch_input("https://example.com"))
    assert result is not None
    assert result.matched_text == "https://example.com"
    assert result.title == "example.com"
    assert result.preview_type == PREVIEW_TYPE_NONE
    assert result.thumbnail is None


async def test_fetcher_sets_video_preview_type_when_og_video_present() -> None:
    def handler(url: str) -> _FakeRoute:
        if urlsplit(url).path == "/img.jpg":
            return _FakeRoute(
                status=200,
                headers={"content-type": "image/jpeg"},
                body=bytes([0]),
            )
        return _FakeRoute(
            status=200,
            headers={"content-type": "text/html"},
            body="""<html><head>
<meta property="og:title" content="V">
<meta property="og:image" content="https://example.com/img.jpg">
<meta property="og:video" content="https://example.com/v.mp4">
</head></html>""",
        )

    fetcher = _make_fetcher(handler)
    result = await fetcher.fetch(_fetch_input("https://example.com"))
    assert result is not None
    assert result.preview_type == PREVIEW_TYPE_VIDEO


async def test_fetcher_falls_back_to_title_tag() -> None:
    fetcher = _make_fetcher(
        lambda url: _FakeRoute(
            status=200,
            headers={"content-type": "text/html"},
            body="<html><head><title>Bare Title</title></head></html>",
        )
    )
    result = await fetcher.fetch(_fetch_input("https://example.com"))
    assert result is not None
    assert result.title == "Bare Title"


async def test_fetcher_decodes_html_entities_in_title() -> None:
    fetcher = _make_fetcher(
        lambda url: _FakeRoute(
            status=200,
            headers={"content-type": "text/html"},
            body="<html><head><title>Foo &amp; Bar</title></head></html>",
        )
    )
    result = await fetcher.fetch(_fetch_input("https://example.com"))
    assert result is not None
    assert result.title == "Foo & Bar"


async def test_fetcher_resolves_relative_og_image() -> None:
    requested: list[str] = []

    def handler(url: str) -> _FakeRoute:
        parsed = urlsplit(url)
        if parsed.hostname == "example.com" and parsed.path == "/img.jpg":
            requested.append(url)
            return _FakeRoute(
                status=200,
                headers={"content-type": "image/jpeg"},
                body=bytes([1]),
            )
        return _FakeRoute(
            status=200,
            headers={"content-type": "text/html"},
            body=(
                "<html><head>"
                '<meta property="og:image" content="/img.jpg">'
                "</head></html>"
            ),
        )

    fetcher = _make_fetcher(handler)
    result = await fetcher.fetch(_fetch_input("https://example.com/page"))
    assert result is not None
    assert result.thumbnail is not None
    assert requested == ["https://example.com/img.jpg"]


async def test_fetcher_accepts_png_og_image_as_raw_bytes() -> None:
    png_bytes = bytes([0x89, 0x50, 0x4E, 0x47])

    def handler(url: str) -> _FakeRoute:
        if urlsplit(url).path == "/img.png":
            return _FakeRoute(
                status=200, headers={"content-type": "image/png"}, body=png_bytes
            )
        return _FakeRoute(
            status=200,
            headers={"content-type": "text/html"},
            body="""<html><head>
<meta property="og:title" content="X">
<meta property="og:image" content="https://example.com/img.png">
</head></html>""",
        )

    fetcher = _make_fetcher(handler)
    result = await fetcher.fetch(_fetch_input("https://example.com"))
    assert result is not None
    assert result.title == "X"
    assert isinstance(result.thumbnail, WaLinkPreviewThumbnailBytes)
    assert len(result.thumbnail.bytes) == 4


async def test_fetcher_blocks_private_host() -> None:
    fetcher = _make_fetcher(lambda url: _FakeRoute(status=200))
    result = await fetcher.fetch(_fetch_input("http://127.0.0.1"))
    assert result is None


async def test_fetcher_blocks_localhost_subdomains() -> None:
    fetcher = _make_fetcher(lambda url: _FakeRoute(status=200))
    result = await fetcher.fetch(_fetch_input("http://internal.localhost/secret"))
    assert result is None


async def test_fetcher_blocks_ipv6_link_local() -> None:
    fetcher = _make_fetcher(lambda url: _FakeRoute(status=200))
    result = await fetcher.fetch(_fetch_input("http://[fe80::1]/"))
    assert result is None


async def test_fetcher_blocks_ipv6_unique_local() -> None:
    fetcher = _make_fetcher(lambda url: _FakeRoute(status=200))
    result = await fetcher.fetch(_fetch_input("http://[fd00::1]/"))
    assert result is None


async def test_fetcher_drops_truncated_thumbnail_without_content_length() -> None:
    def handler(url: str) -> _FakeRoute:
        if urlsplit(url).path == "/img.jpg":
            return _FakeRoute(
                status=200,
                headers={"content-type": "image/jpeg"},
                body=io.BytesIO(bytes(20_000)),
            )
        return _FakeRoute(
            status=200,
            headers={"content-type": "text/html"},
            body='<html><head><meta property="og:image" content="https://example.com/img.jpg"></head></html>',
        )

    fetcher = _make_fetcher(handler, max_thumbnail_bytes=1024)
    result = await fetcher.fetch(_fetch_input("https://example.com"))
    assert result is not None
    assert result.thumbnail is None


async def test_fetcher_with_allow_private_hosts_permits_loopback() -> None:
    fetcher = _make_fetcher(
        lambda url: _FakeRoute(status=500), allow_private_hosts=True
    )
    result = await fetcher.fetch(_fetch_input("http://127.0.0.1"))
    assert result is not None
    assert result.title == "127.0.0.1"


async def test_fetcher_caps_html_bytes() -> None:
    huge = "x" * 200_000 + "<title>NeverReached</title>"
    fetcher = _make_fetcher(
        lambda url: _FakeRoute(
            status=200, headers={"content-type": "text/html"}, body=huge
        ),
        max_html_bytes=1024,
    )
    result = await fetcher.fetch(_fetch_input("https://example.com"))
    assert result is not None
    assert result.title != "NeverReached"


async def test_fetcher_returns_stream_variant_for_large_content_length() -> None:
    def handler(url: str) -> _FakeRoute:
        if urlsplit(url).path == "/img.jpg":
            return _FakeRoute(
                status=200,
                headers={
                    "content-type": "image/jpeg",
                    "content-length": str(80_000),
                },
                body=io.BytesIO(bytes(80_000)),
            )
        return _FakeRoute(
            status=200,
            headers={"content-type": "text/html"},
            body="""<html><head>
<meta property="og:title" content="Big">
<meta property="og:image" content="https://example.com/img.jpg">
</head></html>""",
        )

    fetcher = _make_fetcher(handler)
    result = await fetcher.fetch(_fetch_input("https://example.com"))
    assert result is not None
    assert isinstance(result.thumbnail, WaLinkPreviewThumbnailStream)
    assert result.thumbnail.content_length == 80_000
    result.thumbnail.stream.close()


async def test_fetcher_drops_thumbnail_over_max_bytes() -> None:
    def handler(url: str) -> _FakeRoute:
        if urlsplit(url).path == "/img.jpg":
            return _FakeRoute(
                status=200,
                headers={"content-type": "image/jpeg", "content-length": "500000"},
                body=io.BytesIO(b""),
            )
        return _FakeRoute(
            status=200,
            headers={"content-type": "text/html"},
            body="""<html><head>
<meta property="og:title" content="Huge">
<meta property="og:image" content="https://example.com/img.jpg">
</head></html>""",
        )

    fetcher = _make_fetcher(handler, max_thumbnail_bytes=262_144)
    result = await fetcher.fetch(_fetch_input("https://example.com"))
    assert result is not None
    assert result.thumbnail is None


async def test_fetcher_follows_redirects() -> None:
    def handler(url: str) -> _FakeRoute:
        if urlsplit(url).hostname == "short.example.com":
            return _FakeRoute(
                status=301, headers={"location": "https://full.example.com/page"}
            )
        return _FakeRoute(
            status=200,
            headers={"content-type": "text/html"},
            body="<html><head><title>Redirected</title></head></html>",
        )

    fetcher = _make_fetcher(handler)
    result = await fetcher.fetch(_fetch_input("https://short.example.com"))
    assert result is not None
    assert result.title == "Redirected"
