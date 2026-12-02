"""Noise handshake configuration shapes (mirrors ``src/transport/noise/types.ts``)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from zapy._crypto.curves.types import SignalKeyPair
from zapy._signal.types import RegistrationInfo, SignedPreKeyRecord
from zapy._transport.noise.cert import WaNoiseRootCa

PayloadSource = bytes | Callable[[], "bytes | Awaitable[bytes]"]


@dataclass(frozen=True, slots=True)
class WaPayloadCommonConfig:
    """Fields shared by login and registration payload configs."""

    version_base: str | None = None
    device_browser: str | None = None
    device_os_display_name: str | None = None
    device_os_version: str | None = None
    passive: bool = False
    pull: bool | None = None
    user_agent: Any = None
    web_info: Any = None


@dataclass(frozen=True, slots=True)
class WaLoginPayloadConfig(WaPayloadCommonConfig):
    """Config for the login (returning-device) handshake payload."""

    username: int = 0
    device: int | None = None
    lid_db_migrated: bool = False
    login_counter: int | None = None
    connect_attempt_count: int | None = None


@dataclass(frozen=True, slots=True)
class WaRegistrationPayloadConfig(WaPayloadCommonConfig):
    """Config for the first-pairing registration payload."""

    registration_info: RegistrationInfo | None = None
    signed_pre_key: SignedPreKeyRecord | None = None
    build_hash: bytes | None = None
    device_props: bytes | None = None
    require_full_sync: bool = False


@dataclass(frozen=True, slots=True)
class WaNoiseConfig:
    """Everything ``WaNoiseSession.start`` needs for one handshake."""

    client_static_key_pair: SignalKeyPair | None = None
    is_registered: bool = False
    login_payload: PayloadSource | None = None
    registration_payload: PayloadSource | None = None
    login_payload_config: WaLoginPayloadConfig | None = None
    registration_payload_config: WaRegistrationPayloadConfig | None = None
    server_static_key: bytes | None = None
    routing_info: bytes | None = None
    protocol_header: bytes | None = None
    verify_certificate_chain: bool = True
    trusted_root_ca: WaNoiseRootCa | None = None
