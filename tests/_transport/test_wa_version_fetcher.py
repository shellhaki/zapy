"""Version-fetcher tests (injected fetch; no network)."""

from __future__ import annotations

import re

import pytest

from zapy._transport.wa_version_fetcher import (
    WaFetchFn,
    WaFetchLatestMobileVersionOptions,
    WaFetchVersionOptions,
    fetch_latest_wa_mobile_version,
    fetch_latest_wa_web_version,
)


def _text(body: str) -> WaFetchFn:
    async def fetch(url: str, headers: dict[str, str], timeout_s: float) -> str:
        assert url.startswith("https://")
        assert headers
        assert timeout_s > 0
        return body

    return fetch


async def test_web_version_parses_client_revision() -> None:
    latest = await fetch_latest_wa_web_version(
        WaFetchVersionOptions(fetch=_text('... "client_revision": 1051234567, ...'))
    )
    assert latest.version == "2.3000.1051234567"
    assert latest.parts == (2, 3000, 1051234567)


async def test_web_version_rejects_missing_revision() -> None:
    with pytest.raises(ValueError, match="client_revision not found"):
        await fetch_latest_wa_web_version(WaFetchVersionOptions(fetch=_text("{}")))


async def test_mobile_version_scrapes_listing_page() -> None:
    latest = await fetch_latest_wa_mobile_version(
        WaFetchLatestMobileVersionOptions(
            fetch=_text("<html>2.26.12.74</html>"),
        )
    )
    assert latest.version == "2.26.12.74"
    assert latest.parts == (2, 26, 12, 74)


async def test_mobile_version_rejects_garbage() -> None:
    with pytest.raises(ValueError, match="not found"):
        await fetch_latest_wa_mobile_version(
            WaFetchLatestMobileVersionOptions(fetch=_text("<html>no version</html>"))
        )


async def test_mobile_version_honours_custom_pattern_and_url() -> None:
    seen: dict[str, object] = {}

    async def fetch(url: str, headers: dict[str, str], timeout_s: float) -> str:
        seen["url"] = url
        return "release v9.9.9.9 here"

    latest = await fetch_latest_wa_mobile_version(
        WaFetchLatestMobileVersionOptions(
            url="https://example.invalid/list",
            version_pattern=re.compile(r"v(\d+\.\d+\.\d+\.\d+)"),
            fetch=fetch,
        )
    )
    assert seen["url"] == "https://example.invalid/list"
    assert latest.version == "9.9.9.9"


async def test_fetch_failure_surfaces_labelled_error() -> None:
    async def fetch(url: str, headers: dict[str, str], timeout_s: float) -> str:
        raise ConnectionError("down")

    with pytest.raises(ValueError, match="failed to fetch sw.js"):
        await fetch_latest_wa_web_version(WaFetchVersionOptions(fetch=fetch))
