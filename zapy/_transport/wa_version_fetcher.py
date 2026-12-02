"""WhatsApp version fetchers (mirrors ``src/transport/wa-version-fetcher.ts``)."""

from __future__ import annotations

import inspect
import re
import time
import urllib.request
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

_DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
_DEFAULT_TIMEOUT_MS = 10_000

_SW_JS_URL = "https://web.whatsapp.com/sw.js"
_CLIENT_REVISION_PATTERN = re.compile(r'\\?"client_revision\\?":\s*(\d+)')
_MOBILE_SOURCE_URL = "https://whatsapp-messenger.en.uptodown.com/android"
_MOBILE_VERSION_PATTERN = re.compile(r"\b(2(?:\.\d{1,4}){3})\b")

WaFetchFn = Callable[[str, dict[str, str], float], "str | Awaitable[str]"]
"""Fetch ``url`` with headers within timeout seconds; returns body text."""


def _default_fetch(url: str, headers: dict[str, str], timeout_s: float) -> str:
    request = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(request, timeout=timeout_s) as response:
        status = getattr(response, "status", 200)
        if status < 200 or status >= 300:
            raise ValueError(f"http {status}")
        body: bytes = response.read()
        return body.decode("utf-8", errors="replace")


@dataclass(frozen=True, slots=True)
class WaFetchVersionOptions:
    """Shared options for the version fetchers."""

    proxy: Any | None = None
    timeout_ms: float | None = None
    user_agent: str | None = None
    headers: dict[str, str] | None = None
    fetch: WaFetchFn | None = None


@dataclass(frozen=True, slots=True)
class WaFetchLatestMobileVersionOptions(WaFetchVersionOptions):
    """Mobile options: overridable source URL and version pattern."""

    url: str | None = None
    version_pattern: Any | None = None


@dataclass(frozen=True, slots=True)
class WaLatestWebVersion:
    """Web version in the ``2.3000.x`` form."""

    version: str
    parts: tuple[int, int, int]


@dataclass(frozen=True, slots=True)
class WaLatestMobileVersion:
    """Android version in the 4-part ``2.x.x.x`` form."""

    version: str
    parts: tuple[int, int, int, int]


async def _fetch_source_text(
    url: str,
    label: str,
    default_headers: dict[str, str],
    options: WaFetchVersionOptions,
) -> str:
    timeout_ms = (
        options.timeout_ms if options.timeout_ms is not None else _DEFAULT_TIMEOUT_MS
    )
    headers = dict(default_headers)
    headers["user-agent"] = options.user_agent or _DEFAULT_USER_AGENT
    for key, value in (options.headers or {}).items():
        headers[key.lower()] = value
    fetch = options.fetch or _default_fetch
    deadline = time.monotonic() + timeout_ms / 1000
    try:
        raw = fetch(url, headers, timeout_ms / 1000)
        text = await raw if inspect.isawaitable(raw) else raw
    except Exception as error:
        raise ValueError(f"failed to fetch {label}: {error}")
    if time.monotonic() > deadline:
        raise ValueError(f"failed to fetch {label}: timed out after {timeout_ms}ms")
    if not isinstance(text, str):
        raise ValueError(f"failed to fetch {label}: unexpected body type")
    return text


async def fetch_latest_wa_web_version(
    options: WaFetchVersionOptions | None = None,
) -> WaLatestWebVersion:
    """Fetch the current WhatsApp Web ``client_revision`` as a version."""
    opts = options or WaFetchVersionOptions()
    body = await _fetch_source_text(
        _SW_JS_URL, "sw.js", {"sec-fetch-site": "none"}, opts
    )
    match = _CLIENT_REVISION_PATTERN.search(body)
    if not match:
        raise ValueError("client_revision not found in sw.js response")
    try:
        revision = int(match.group(1))
    except ValueError:
        raise ValueError(f"invalid client_revision in sw.js: {match.group(1)}")
    if revision <= 0 or abs(revision) > 2**53 - 1:
        raise ValueError(f"invalid client_revision in sw.js: {match.group(1)}")
    return WaLatestWebVersion(version=f"2.3000.{revision}", parts=(2, 3000, revision))


async def fetch_latest_wa_mobile_version(
    options: WaFetchLatestMobileVersionOptions | None = None,
) -> WaLatestMobileVersion:
    """Scrape the current WhatsApp for Android version from a listing page."""
    opts = options or WaFetchLatestMobileVersionOptions()
    pattern = opts.version_pattern or _MOBILE_VERSION_PATTERN
    body = await _fetch_source_text(
        opts.url or _MOBILE_SOURCE_URL,
        "wa-mobile version page",
        {
            "accept": "text/html,application/xhtml+xml",
            "accept-language": "en-US,en;q=0.9",
        },
        opts,
    )
    match = pattern.search(body)
    version = match.group(1) if match else None
    if not version:
        raise ValueError("wa-mobile version not found in page response")
    parts = version.split(".")
    numbers: list[int] = []
    for part in parts:
        try:
            numbers.append(int(part))
        except ValueError:
            raise ValueError(f"invalid wa-mobile version parsed from page: {version}")
    if len(numbers) != 4 or any(n < 0 or abs(n) > 2**53 - 1 for n in numbers):
        raise ValueError(f"invalid wa-mobile version parsed from page: {version}")
    first, second, third, fourth = numbers
    return WaLatestMobileVersion(version=version, parts=(first, second, third, fourth))


__all__ = [
    "WaFetchLatestMobileVersionOptions",
    "WaFetchVersionOptions",
    "WaLatestMobileVersion",
    "WaLatestWebVersion",
    "fetch_latest_wa_mobile_version",
    "fetch_latest_wa_web_version",
]
