"""Tests for link-preview resolution (no oracle test file; covers the port)."""

from __future__ import annotations

from typing import Any

import pytest

from zapy._infra.log import create_noop_logger
from zapy._message.messaging.link_preview import (
    INLINE_THUMBNAIL_MAX_BYTES,
    ResolveLinkPreviewDeps,
    WaLinkPreviewFetchInput,
    WaLinkPreviewOptions,
    WaLinkPreviewOverride,
    WaLinkPreviewResolved,
    find_first_link,
    resolve_link_preview,
)
from zapy._proto import WAProto_pb2

_LOGGER = create_noop_logger()


def _deps(**overrides: Any) -> ResolveLinkPreviewDeps:
    kwargs: dict[str, Any] = {"logger": _LOGGER, "options": WaLinkPreviewOptions()}
    kwargs.update(overrides)
    return ResolveLinkPreviewDeps(**kwargs)


def test_find_first_link_detects_and_trims_urls() -> None:
    found = find_first_link("see https://example.com/a_(b) now")
    assert found is not None
    assert found.url == "https://example.com/a_(b)"
    assert found.matched_text == "https://example.com/a_(b)"

    trimmed = find_first_link("(see https://x.com/page).")
    assert trimmed is not None
    assert trimmed.url == "https://x.com/page"

    assert find_first_link("no link here") is None
    assert find_first_link("ftp://example.com/x") is None


async def test_resolve_returns_none_when_disabled_or_linkless() -> None:
    assert await resolve_link_preview("https://example.com", False, _deps()) is None
    assert (
        await resolve_link_preview(
            "https://example.com",
            None,
            _deps(options=WaLinkPreviewOptions(enabled=False)),
        )
        is None
    )
    assert await resolve_link_preview("no link", None, _deps()) is None


async def test_resolve_fetches_preview_and_inlines_small_thumbnail() -> None:
    async def fetch(fetch_input: WaLinkPreviewFetchInput) -> Any:
        assert fetch_input.url == "https://example.com/p"
        return WaLinkPreviewResolved(
            matched_text="https://example.com/p",
            preview_type=WAProto_pb2.Message.ExtendedTextMessage.PreviewType.Value(
                "NONE"
            ),
            title="Example",
            description="desc",
            thumbnail_bytes=b"\xff" * 16,
            thumbnail_width=10,
            thumbnail_height=20,
        )

    result = await resolve_link_preview(
        "go https://example.com/p",
        None,
        _deps(
            fetcher=fetch,
            options=WaLinkPreviewOptions(upload_hq_thumbnail=False),
        ),
    )
    assert result is not None
    assert result.resolved.title == "Example"
    assert result.thumbnail_fields["jpegThumbnail"] == b"\xff" * 16
    assert result.thumbnail_fields["thumbnailWidth"] == 10
    assert result.thumbnail_fields["thumbnailHeight"] == 20
    assert "thumbnailDirectPath" not in result.thumbnail_fields


async def test_resolve_override_skips_fetch_and_rejects_empty_match() -> None:
    async def fail_fetch(fetch_input: WaLinkPreviewFetchInput) -> Any:
        raise AssertionError("fetcher must not run for overrides")

    result = await resolve_link_preview(
        "go https://example.com/p",
        WaLinkPreviewOverride(title="T", description="D"),
        _deps(fetcher=fail_fetch),
    )
    assert result is not None
    assert result.resolved.title == "T"
    assert result.resolved.matched_text == "https://example.com/p"
    assert result.thumbnail_fields == {}

    assert (
        await resolve_link_preview(
            "no link here", WaLinkPreviewOverride(title="T"), _deps()
        )
        is None
    )


async def test_resolve_requires_fetcher_for_auto_detect() -> None:
    with pytest.raises(ValueError, match="requires a fetcher"):
        await resolve_link_preview("go https://example.com/p", None, _deps())


async def test_resolve_thumbnail_with_default_options_raises_not_implemented() -> None:
    async def fetch(fetch_input: WaLinkPreviewFetchInput) -> Any:
        return WaLinkPreviewResolved(
            matched_text="https://example.com/big",
            thumbnail_bytes=b"\xff" * (INLINE_THUMBNAIL_MAX_BYTES + 1),
        )

    with pytest.raises(NotImplementedError, match="not ported yet"):
        await resolve_link_preview(
            "go https://example.com/big", None, _deps(fetcher=fetch)
        )

    async def fetch_small(fetch_input: WaLinkPreviewFetchInput) -> Any:
        return WaLinkPreviewResolved(
            matched_text="https://example.com/small",
            thumbnail_bytes=b"\xff" * 16,
        )

    with pytest.raises(NotImplementedError, match="not ported yet"):
        await resolve_link_preview(
            "go https://example.com/small", None, _deps(fetcher=fetch_small)
        )
