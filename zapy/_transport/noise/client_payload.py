"""Login/registration handshake payloads (mirrors ``WaClientPayload.ts``).

Version strings default to the vendored ``version.json`` shipped inside
this package, exactly like the TS ``WA_VERSION`` import.
"""

from __future__ import annotations

import json
import locale
import re
import sys
from importlib import resources as _resources

from zapy._crypto.core.primitives import md5_bytes
from zapy._proto import WAProto_pb2
from zapy._transport.noise.types import (
    WaLoginPayloadConfig,
    WaRegistrationPayloadConfig,
)
from zapy._util.bytes import int_to_bytes


def _load_wa_version() -> str:
    """Read the vendored WhatsApp Web version (ships inside the wheel)."""
    data = json.loads(
        _resources.files("zapy._transport.noise")
        .joinpath("version.json")
        .read_text(encoding="utf-8")
    )
    version = data.get("waWeb")
    if not isinstance(version, str) or not version:
        raise ValueError("vendored version.json has no waWeb version string")
    return version


_WA_VERSION: str = _load_wa_version()

_MAX_SAFE_INTEGER = 2**53 - 1
_OS_VERSION_RE = re.compile(r"^[0-9.]+$")
_INT_PREFIX_RE = re.compile(r"\s*[+-]?\d+")


def _parse_int_prefix(text: str) -> int | None:
    match = _INT_PREFIX_RE.match(text)
    return int(match.group(0)) if match else None


def _is_safe(value: int | None) -> bool:
    return (
        value is not None
        and not isinstance(value, bool)
        and abs(value) <= _MAX_SAFE_INTEGER
    )


def _parse_version(version_base: str) -> dict[str, int | None]:
    parts = version_base.split(".")
    primary = _parse_int_prefix(parts[0])
    secondary = _parse_int_prefix(parts[1]) if len(parts) > 1 else 3000
    tertiary = _parse_int_prefix(parts[2]) if len(parts) > 2 else 0
    quaternary = _parse_int_prefix(parts[3]) if len(parts) > 3 else None
    quinary = _parse_int_prefix(parts[4]) if len(parts) > 4 else None
    for value in (primary, secondary, tertiary):
        if not _is_safe(value):
            raise ValueError(f"invalid versionBase: {version_base}")
    if len(parts) > 3 and (quaternary is None or not _is_safe(quaternary)):
        raise ValueError(f"invalid versionBase: {version_base}")
    if len(parts) > 4 and (quinary is None or not _is_safe(quinary)):
        raise ValueError(f"invalid versionBase: {version_base}")
    return {
        "primary": primary,
        "secondary": secondary,
        "tertiary": tertiary,
        "quaternary": quaternary,
        "quinary": quinary,
    }


def _resolve_locale() -> tuple[str, str]:
    name = (locale.getlocale()[0] or "en-US").replace("_", "-")
    parts = name.split("-")
    language = (parts[0] if parts else "en") or "en"
    country = (parts[1] if len(parts) > 1 else "US") or "US"
    return language.lower(), country.upper()


def _parse_os_version(os_version: str | None) -> dict[str, int] | None:
    if os_version is None or not _OS_VERSION_RE.match(os_version):
        return None
    parts = os_version.split(".")
    if not parts[0]:
        return None
    primary = int(parts[0])
    if abs(primary) > _MAX_SAFE_INTEGER:
        return None
    out: dict[str, int] = {"primary": primary}
    if len(parts) > 1 and parts[1]:
        secondary = int(parts[1])
        if abs(secondary) <= _MAX_SAFE_INTEGER:
            out["secondary"] = secondary
    if len(parts) > 2 and parts[2]:
        tertiary = int(parts[2])
        if abs(tertiary) <= _MAX_SAFE_INTEGER:
            out["tertiary"] = tertiary
    return out


_PLATFORM_BY_BROWSER = {
    "chrome": "CHROME",
    "firefox": "FIREFOX",
    "ie": "IE",
    "opera": "OPERA",
    "safari": "SAFARI",
    "edge": "EDGE",
    "electron": "DESKTOP",
    "desktop": "DESKTOP",
    "ipad": "IPAD",
    "tablet": "ANDROID_TABLET",
    "android tablet": "ANDROID_TABLET",
    "ohana": "OHANA",
    "aloha": "ALOHA",
    "catalina": "CATALINA",
}


def _default_user_agent(
    version_base: str, version: dict[str, int | None] | None = None
) -> dict[str, object]:
    parsed = version if version is not None else _parse_version(version_base)
    language, country = _resolve_locale()
    app_version: dict[str, int] = {
        "primary": parsed["primary"],  # type: ignore[dict-item]
        "secondary": parsed["secondary"],  # type: ignore[dict-item]
        "tertiary": parsed["tertiary"],  # type: ignore[dict-item]
    }
    if parsed["quaternary"] is not None:
        app_version["quaternary"] = parsed["quaternary"]
    if parsed["quinary"] is not None:
        app_version["quinary"] = parsed["quinary"]
    return {
        "platform": int(WAProto_pb2.ClientPayload.UserAgent.Platform.WEB),
        "releaseChannel": int(
            WAProto_pb2.ClientPayload.UserAgent.ReleaseChannel.RELEASE
        ),
        "appVersion": app_version,
        "mcc": "000",
        "mnc": "000",
        "osVersion": "0.1",
        "manufacturer": "",
        "device": "Desktop",
        "osBuildNumber": "0.1",
        "localeLanguageIso6391": language,
        "localeCountryIso31661Alpha2": country,
    }


def _default_device_props(
    device_browser: str | None,
    device_os_display_name: str | None,
    device_os_version: str | None,
    require_full_sync: bool,
) -> bytes:
    os_version = _parse_os_version(
        device_os_version if device_os_version is not None else get_runtime_os_version()
    )
    fields: dict[str, object] = {
        "os": device_os_display_name
        if device_os_display_name is not None
        else sys.platform,
        "platformType": resolve_device_props_platform_type(device_browser),
        "requireFullSync": require_full_sync,
        "historySyncConfig": {
            "storageQuotaMb": 114149,
            "inlineInitialPayloadInE2EeMsg": True,
            "supportCallLogHistory": True,
            "supportBotUserAgentChatHistory": True,
            "supportCagReactionsAndPolls": True,
            "supportBizHostedMsg": True,
            "supportRecentSyncChunkMessageCountTuning": True,
            "supportHostedGroupMsg": True,
            "supportFbidBotChatHistory": True,
            "supportMessageAssociation": True,
            "supportGroupHistory": True,
            "thumbnailSyncDaysLimit": 60,
            "supportManusHistory": True,
            "supportHatchHistory": True,
            "supportedBotChannelFbids": [],
        },
    }
    if os_version is not None:
        fields["version"] = os_version
    return bytes(WAProto_pb2.DeviceProps(**fields).SerializeToString())


def _build_common_payload(
    version_base: str | None,
    passive: bool,
    pull: bool | None,
    default_pull: bool,
    user_agent: object,
    web_info: object,
    version: dict[str, int | None] | None = None,
) -> dict[str, object]:
    base = version_base if version_base is not None else _WA_VERSION
    return {
        "passive": passive,
        "pull": default_pull if pull is None else pull,
        "connectType": int(WAProto_pb2.ClientPayload.ConnectType.WIFI_UNKNOWN),
        "connectReason": int(WAProto_pb2.ClientPayload.ConnectReason.USER_ACTIVATED),
        "userAgent": user_agent
        if user_agent is not None
        else _default_user_agent(base, version),
        "webInfo": web_info
        if web_info is not None
        else {
            "webSubPlatform": int(
                WAProto_pb2.ClientPayload.WebInfo.WebSubPlatform.WEB_BROWSER
            )
        },
    }


def resolve_device_props_platform_type(device_browser: str | None) -> int:
    """Map a browser label to the ``DeviceProps.PlatformType`` number."""
    normalized = (device_browser or "").strip().lower()
    name = _PLATFORM_BY_BROWSER.get(normalized, "UNKNOWN")
    return int(getattr(WAProto_pb2.DeviceProps.PlatformType, name))


def build_login_payload(config: WaLoginPayloadConfig) -> bytes:
    """Build the login (returning-device) handshake payload."""
    if (
        isinstance(config.username, bool)
        or not isinstance(config.username, int)
        or config.username <= 0
        or abs(config.username) > _MAX_SAFE_INTEGER
    ):
        raise ValueError("login payload requires a valid numeric username")
    common = _build_common_payload(
        config.version_base,
        config.passive,
        config.pull,
        True,
        config.user_agent,
        config.web_info,
    )
    message = WAProto_pb2.ClientPayload(
        username=config.username,
        device=config.device if config.device is not None else 0,
        lc=config.login_counter if config.login_counter is not None else 0,
        connectAttemptCount=config.connect_attempt_count
        if config.connect_attempt_count is not None
        else 0,
        lidDbMigrated=config.lid_db_migrated,
        **common,
    )
    return bytes(message.SerializeToString())


def build_registration_payload(config: WaRegistrationPayloadConfig) -> bytes:
    """Build the first-pairing registration handshake payload."""
    info = config.registration_info
    if (
        info is None
        or isinstance(info.registration_id, bool)
        or not isinstance(info.registration_id, int)
        or abs(info.registration_id) > _MAX_SAFE_INTEGER
        or info.registration_id <= 0
    ):
        raise ValueError("registration payload requires a valid registrationId")
    registration_id = info.registration_id
    signed_pre_key = config.signed_pre_key
    if (
        signed_pre_key is None
        or isinstance(signed_pre_key.key_id, bool)
        or not isinstance(signed_pre_key.key_id, int)
        or abs(signed_pre_key.key_id) > _MAX_SAFE_INTEGER
        or signed_pre_key.key_id <= 0
    ):
        raise ValueError("registration payload requires a valid signedPreKeyId")

    if config.version_base is not None:
        version_base = config.version_base
    else:
        version_base = _WA_VERSION
    version = _parse_version(version_base)
    common = _build_common_payload(
        version_base,
        config.passive,
        config.pull,
        False,
        config.user_agent,
        config.web_info,
        version,
    )
    pairing = {
        "buildHash": config.build_hash
        if config.build_hash is not None
        else md5_bytes(version_base),
        "deviceProps": config.device_props
        if config.device_props is not None
        else _default_device_props(
            config.device_browser,
            config.device_os_display_name,
            config.device_os_version,
            config.require_full_sync,
        ),
        "eRegid": int_to_bytes(4, registration_id),
        "eKeytype": int_to_bytes(1, 5),
        "eIdent": bytes(info.identity_key_pair.pub_key),
        "eSkeyId": int_to_bytes(3, signed_pre_key.key_id),
        "eSkeyVal": bytes(signed_pre_key.key_pair.pub_key),
        "eSkeySig": bytes(signed_pre_key.signature),
    }
    message = WAProto_pb2.ClientPayload(devicePairingData=pairing, **common)
    return bytes(message.SerializeToString())


def get_runtime_os_version() -> str | None:
    """Best-effort OS version, mirroring the TS runtime helper."""
    import platform

    raw = platform.release()
    if not raw:
        return None
    if sys.platform == "win32":
        chunks = raw.split(".")
        major = chunks[0] if chunks else ""
        if major == "10":
            build = int(chunks[2]) if len(chunks) > 2 and chunks[2].isdigit() else 0
            return "11" if build >= 22000 else "10"
        return major or None
    if sys.platform == "darwin":
        chunks = raw.split(".")
        try:
            darwin_major = int(chunks[0])
        except ValueError:
            return raw
        if darwin_major >= 20:
            minor = chunks[1] if len(chunks) > 1 else "0"
            return f"{darwin_major - 9}.{minor}"
        return raw
    return raw
