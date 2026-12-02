"""First-link detection (mirrors ``src/message/addons/link-preview/detect.ts``)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import ParseResult, urlparse

_URL_RE = re.compile(r"\bhttps?://\S+", re.IGNORECASE)
_TRAILING_PUNCT = ".,;:!?\"'»›>"
_WRAPPER_OPENERS = {")": "(", "]": "[", "}": "{"}


@dataclass(frozen=True, slots=True)
class WaDetectedLink:
    """The first URL found in a text plus the exact matched substring."""

    matched_text: str
    url: ParseResult


def find_first_link(text: str) -> WaDetectedLink | None:
    """Return the first ``http(s)`` URL in ``text``, or ``None``.

    Trailing sentence punctuation and unbalanced closing wrappers are
    stripped from the match, exactly like the TS ``findFirstLink``.
    """
    match = _URL_RE.search(text)
    if match is None:
        return None
    raw = _strip_trailing(match.group(0))
    if not raw:
        return None
    try:
        url = urlparse(raw)
    except ValueError:
        return None
    if url.scheme not in ("http", "https"):
        return None
    if not url.hostname:
        return None
    return WaDetectedLink(matched_text=raw, url=url)


def _strip_trailing(raw: str) -> str:
    """Drop trailing punctuation and unbalanced closing wrappers."""
    text = raw
    while text:
        last = text[-1]
        if last in _TRAILING_PUNCT:
            text = text[:-1]
            continue
        opener = _WRAPPER_OPENERS.get(last)
        if opener is None:
            break
        # Only strip the closing wrapper when it is unbalanced (no matching
        # opener inside the candidate). Keeps `/a_(b)` intact while still
        # trimming `(see https://x.com)` down to the bare URL.
        if _count_char(text, last) > _count_char(text, opener):
            text = text[:-1]
            continue
        break
    return text


def _count_char(text: str, char: str) -> int:
    """Count occurrences of a single character."""
    count = 0
    for current in text:
        if current == char:
            count += 1
    return count
