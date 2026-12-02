"""Auth types (mirrors ``src/auth/types.ts``)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from zapy._crypto.curves.types import SignalKeyPair
from zapy._signal.types import RegistrationInfo, SignedPreKeyRecord


@dataclass
class WaAuthCredentials:
    """Auth credentials. Holds private key material — never log or serialize.

    ``noise_key_pair``, ``signed_pre_key``, ``adv_secret_key``,
    ``server_static_key`` and ``companion_enc_static`` are sensitive.
    """

    noise_key_pair: SignalKeyPair
    registration_info: RegistrationInfo
    signed_pre_key: SignedPreKeyRecord
    adv_secret_key: bytes
    signed_pre_identity: Any | None = None
    me_jid: str | None = None
    me_lid: str | None = None
    me_display_name: str | None = None
    companion_enc_static: bytes | None = None
    platform: str | None = None
    server_static_key: bytes | None = None
    server_has_pre_keys: bool = False
    routing_info: bytes | None = None
    last_success_ts: int | None = None
    login_counter: int | None = None
    props_version: int | None = None
    ab_props_version: int | None = None
    connection_location: str | None = None
    account_creation_ts: int | None = None
    device_info: dict[str, Any] | None = None
    push_name: str | None = None
    year_class: int | None = None
    mem_class: int | None = None


WaVersionResolver = str | Callable[[], str | Awaitable[str]]


@dataclass(frozen=True, slots=True)
class WaAuthDangerousOptions:
    """Escape hatches that disable security checks. Do not enable in production."""

    disable_noise_certificate_chain_verification: bool = False
    disable_adv_signature_verification: bool = False
    disable_pair_success_hmac_verification: bool = False
    disable_signed_pre_key_signature_verification: bool = False


@dataclass(frozen=True, slots=True)
class WaMobileTransportOptions:
    """Mobile-transport override (TCP socket + device info)."""

    device_info: dict[str, Any] = field(default_factory=dict)
    tcp_url: str | None = None
    passive: bool = False
    push_name: str | None = None
    year_class: int | None = None
    mem_class: int | None = None


@dataclass
class WaAuthClientOptions:
    """Options for :class:`WaAuthClient` (mirrors ``WaAuthClientOptions``)."""

    device_browser: str | None = None
    device_platform: str | None = None
    device_os_display_name: str | None = None
    device_os_version: str | None = None
    require_full_sync: bool = False
    version: str | Callable[[], str | Awaitable[str]] | None = None
    dangerous: WaAuthDangerousOptions | None = None
    mobile_transport: WaMobileTransportOptions | None = None


@dataclass(frozen=True, slots=True)
class WaAuthSocketOptions:
    """Socket options subset the auth layer forwards to comms."""

    url: str | None = None
    urls: list[str] | None = None
    protocols: list[str] | None = None
    connect_timeout_ms: float | None = None
    reconnect_interval_ms: float | None = None
    timeout_interval_ms: float | None = None
    max_reconnect_attempts: int | None = None
    proxy_ws: Any | None = None


@dataclass(frozen=True, slots=True)
class WaSuccessPersistAttributes:
    """Per-success attributes persisted by ``WaAuthClient``."""

    me_lid: str | None = None
    me_display_name: str | None = None
    companion_enc_static: bytes | None = None
    last_success_ts: int | None = None
    props_version: int | None = None
    ab_props_version: int | None = None
    connection_location: str | None = None
    account_creation_ts: int | None = None
