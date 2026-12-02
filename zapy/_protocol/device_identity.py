"""Device identity resolution (mirrors ``src/protocol/device-identity.ts``)."""

from __future__ import annotations

import sys
from dataclasses import dataclass

from zapy._protocol import defaults as _defaults
from zapy._protocol.browser import get_wa_companion_platform_id


@dataclass(frozen=True, slots=True)
class WaDeviceIdentityOptions:
    """Raw device-identity inputs; unset fields take shared defaults."""

    device_browser: str | None = None
    device_os_display_name: str | None = None
    device_os_version: str | None = None
    device_platform: str | None = None


@dataclass(frozen=True, slots=True)
class WaDeviceIdentity:
    """Fully-resolved device identity advertised to WhatsApp."""

    browser: str
    os_display_name: str
    os_version: str | None
    platform: str


def _runtime_os_display_name() -> str:
    if sys.platform == "win32":
        return "Windows"
    if sys.platform == "darwin":
        return "Mac OS"
    if sys.platform == "linux":
        return "Linux"
    return sys.platform


def resolve_wa_device_identity(options: WaDeviceIdentityOptions) -> WaDeviceIdentity:
    """Resolve identity from raw options, applying the shared defaults."""
    from zapy._transport.noise.client_payload import get_runtime_os_version

    browser = options.device_browser or _defaults.DEVICE_BROWSER
    return WaDeviceIdentity(
        browser=browser,
        os_display_name=options.device_os_display_name or _runtime_os_display_name(),
        os_version=options.device_os_version
        if options.device_os_version is not None
        else get_runtime_os_version(),
        platform=options.device_platform or get_wa_companion_platform_id(browser),
    )
