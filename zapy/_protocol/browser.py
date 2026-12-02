"""Browser labels and companion platform ids (verbatim ``src/protocol/browser.ts``)."""

from __future__ import annotations

WA_BROWSERS: dict[str, str] = {
    "CHROME": "chrome",
    "CHROMIUM": "chromium",
    "FIREFOX": "firefox",
    "SAFARI": "safari",
    "IE": "ie",
    "OPERA": "opera",
    "EDGE": "edge",
}

# Distinct from proto DeviceProps.PlatformType: string ids sent as
# companionPlatformId in the pairing link_code stanza, not the proto enum.
WA_COMPANION_PLATFORM_IDS: dict[str, str] = {
    "UNKNOWN": "0",
    "CHROME": "1",
    "EDGE": "2",
    "FIREFOX": "3",
    "IE": "4",
    "OPERA": "5",
    "SAFARI": "6",
    "ELECTRON": "7",
    "UWP": "8",
    "OTHER_WEB_CLIENT": "9",
}

_BROWSER_TO_PLATFORM_ID: dict[str, str] = {
    WA_BROWSERS["CHROME"]: WA_COMPANION_PLATFORM_IDS["CHROME"],
    WA_BROWSERS["FIREFOX"]: WA_COMPANION_PLATFORM_IDS["FIREFOX"],
    WA_BROWSERS["IE"]: WA_COMPANION_PLATFORM_IDS["IE"],
    WA_BROWSERS["OPERA"]: WA_COMPANION_PLATFORM_IDS["OPERA"],
    WA_BROWSERS["SAFARI"]: WA_COMPANION_PLATFORM_IDS["SAFARI"],
    WA_BROWSERS["EDGE"]: WA_COMPANION_PLATFORM_IDS["EDGE"],
}

_BROWSER_TO_DISPLAY_NAME: dict[str, str] = {
    WA_BROWSERS["CHROME"]: "Chrome",
    WA_BROWSERS["CHROMIUM"]: "Chromium",
    WA_BROWSERS["FIREFOX"]: "Firefox",
    WA_BROWSERS["IE"]: "IE",
    WA_BROWSERS["OPERA"]: "Opera",
    WA_BROWSERS["EDGE"]: "Edge",
    WA_BROWSERS["SAFARI"]: "Safari",
}


def get_wa_companion_platform_id(browser: str) -> str:
    """Companion platform id string for a browser label (``0`` when unknown)."""
    return _BROWSER_TO_PLATFORM_ID.get(browser, WA_COMPANION_PLATFORM_IDS["UNKNOWN"])


def get_browser_display_name(browser: str) -> str | None:
    """Human label for a browser, if it is a known one."""
    return _BROWSER_TO_DISPLAY_NAME.get(browser)
