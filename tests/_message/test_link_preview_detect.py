"""Port of ``src/message/addons/link-preview/__tests__/detect.test.ts``."""

from __future__ import annotations

from zapy._message.addons.link_preview.detect import find_first_link


def test_find_first_link_picks_first_http_url() -> None:
    found = find_first_link("see https://example.com/foo for details")
    assert found is not None
    assert found.matched_text == "https://example.com/foo"
    assert found.url.hostname == "example.com"


def test_find_first_link_picks_link_at_start() -> None:
    found = find_first_link("https://example.com")
    assert found is not None
    assert found.matched_text == "https://example.com"


def test_find_first_link_strips_trailing_sentence_punctuation() -> None:
    found = find_first_link("check https://example.com/path.")
    assert found is not None
    assert found.matched_text == "https://example.com/path"


def test_find_first_link_strips_unbalanced_closing_paren() -> None:
    found = find_first_link("(see https://example.com)")
    assert found is not None
    assert found.matched_text == "https://example.com"


def test_find_first_link_preserves_balanced_parens_inside_url() -> None:
    found = find_first_link("check https://example.com/a_(b)")
    assert found is not None
    assert found.matched_text == "https://example.com/a_(b)"


def test_find_first_link_preserves_balanced_brackets_and_braces() -> None:
    bracketed = find_first_link("https://example.com/path[0]")
    assert bracketed is not None
    assert bracketed.matched_text == "https://example.com/path[0]"
    braced = find_first_link("https://example.com/{x}/y")
    assert braced is not None
    assert braced.matched_text == "https://example.com/{x}/y"


def test_find_first_link_returns_none_when_no_url_present() -> None:
    assert find_first_link("hello world") is None


def test_find_first_link_ignores_non_http_schemes() -> None:
    assert find_first_link("ftp://example.com/file") is None
    assert find_first_link("javascript:alert(1)") is None


def test_find_first_link_does_not_match_glued_word_boundary() -> None:
    assert find_first_link("xhttp://example.com") is None


def test_find_first_link_picks_first_of_multiple_urls() -> None:
    found = find_first_link("a https://one.example b https://two.example")
    assert found is not None
    assert found.matched_text == "https://one.example"
