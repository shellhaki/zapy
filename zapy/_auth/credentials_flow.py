"""Credential lifecycle and comms-config building (mirrors ``credentials-flow.ts``).

Web sessions only. Mobile transport (`WaMobile*`) is out of scope for this
port (see ``PORTING_STATUS.md``): any credentials carrying ``device_info`` or
an explicit ``mobile_transport`` raise ``NotImplementedError``.
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from typing import Any

from zapy._auth.types import WaAuthCredentials, WaAuthSocketOptions
from zapy._crypto.core.random import random_bytes
from zapy._crypto.core.xeddsa import xeddsa_verify
from zapy._crypto.curves.x25519 import X25519
from zapy._infra.log import Logger
from zapy._protocol.jid import get_login_identity
from zapy._signal.registration import create_and_store_initial_keys
from zapy._signal.types import RegistrationInfo, SignedPreKeyRecord
from zapy._store.contracts import WaAuthStore, WaPreKeyStore, WaSignalStore
from zapy._transport.comms import WaCommsConfig
from zapy._transport.noise.types import (
    WaLoginPayloadConfig,
    WaNoiseConfig,
    WaRegistrationPayloadConfig,
)
from zapy._transport.proxy import to_proxy_agent, to_proxy_dispatcher
from zapy._util.primitives import parse_optional_int, to_error

_MOBILE_UNSUPPORTED = (
    "mobile transport is not supported by zapy "
    "(see PORTING_STATUS.md non-goals: WaMobile*)"
)
_MAX_SAFE_INTEGER = 2**53 - 1


def _is_safe(value: object) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and abs(value) <= _MAX_SAFE_INTEGER
    )


async def load_or_create_credentials(
    *,
    logger: Logger,
    auth_store: WaAuthStore,
    signal_store: WaSignalStore,
    pre_key_store: WaPreKeyStore,
    skip_signed_pre_key_signature_verification: bool = False,
) -> WaAuthCredentials:
    """Load persisted credentials, or generate + persist a fresh set."""
    logger.trace("auth credentials loadOrCreate start")
    existing = await auth_store.load()
    if existing is None:
        credentials = await _create_fresh_and_persist_credentials(
            auth_store, signal_store, pre_key_store, logger
        )
        logger.info("created fresh auth credentials")
        return credentials

    logger.debug(
        "auth credentials loaded from store",
        {
            "registered": existing.me_jid is not None,
            "hasServerStaticKey": existing.server_static_key is not None,
        },
    )
    if (
        not existing.me_jid
        and not skip_signed_pre_key_signature_verification
        and not await _has_valid_signed_pre_key(logger, existing)
    ):
        logger.warn("signed pre-key is invalid, regenerating credentials")
        fresh = await _create_fresh_and_persist_credentials(
            auth_store, signal_store, pre_key_store, logger
        )
        logger.info("regenerated credentials due to invalid signed pre-key")
        return fresh

    await _restore_signal_store(signal_store, pre_key_store, existing)
    logger.trace("auth credentials restored into signal store")
    return existing


async def persist_credentials(
    *,
    logger: Logger,
    auth_store: WaAuthStore,
    signal_store: WaSignalStore,
    pre_key_store: WaPreKeyStore,
    credentials: WaAuthCredentials,
) -> None:
    """Persist ``credentials`` through the auth store."""
    logger.trace(
        "persisting auth credentials", {"registered": credentials.me_jid is not None}
    )
    await auth_store.save(credentials)


async def _resolve_version(
    version: str | Callable[[], str | Awaitable[str]] | None,
) -> str | None:
    if version is None or isinstance(version, str):
        return version
    resolved = version()
    if inspect.isawaitable(resolved):
        resolved = await resolved
    if not isinstance(resolved, str) or not resolved:
        raise ValueError("version resolver returned a non-string value")
    return resolved


def assert_valid_version(version: str, mobile: bool) -> None:
    """Reject version strings with the wrong part count (web: 3–5, mobile: 4)."""
    parts = version.split(".")
    all_numeric = all(parse_optional_int(part) is not None for part in parts)
    if mobile:
        if len(parts) != 4 or not all_numeric:
            raise ValueError(
                "mobile session requires a 4-part numeric version "
                f"(e.g. 2.26.27.70), got: {version}"
            )
        return
    if len(parts) < 3 or len(parts) > 5 or not all_numeric:
        raise ValueError(
            "web session requires a 3- to 5-part numeric version "
            f"(e.g. 2.3000.1040229458), got: {version}"
        )


async def build_comms_config(
    logger: Logger,
    credentials: WaAuthCredentials,
    socket_options: WaAuthSocketOptions,
    *,
    device_browser: str | None = None,
    device_os_display_name: str | None = None,
    device_os_version: str | None = None,
    require_full_sync: bool = False,
    version: str | Callable[[], str | Awaitable[str]] | None = None,
    noise_trusted_root_ca: Any | None = None,
    disable_noise_certificate_chain_verification: bool = False,
    connect_attempt_count: int | None = None,
) -> WaCommsConfig:
    """Build the comms config for the next connection from loaded credentials."""
    me_jid = credentials.me_jid
    login_identity = get_login_identity(me_jid) if me_jid is not None else None
    registered = login_identity is not None
    if credentials.device_info is not None:
        raise NotImplementedError(_MOBILE_UNSUPPORTED)
    logger.debug(
        "building comms config from credentials",
        {
            "registered": registered,
            "hasServerStaticKey": credentials.server_static_key is not None,
            "mobile": False,
            "mobileSource": "none",
        },
    )

    resolved_version = await _resolve_version(version)
    if resolved_version is not None:
        assert_valid_version(resolved_version, False)

    version_base = resolved_version
    noise = WaNoiseConfig(
        client_static_key_pair=credentials.noise_key_pair,
        is_registered=registered,
        server_static_key=credentials.server_static_key if registered else None,
        routing_info=credentials.routing_info,
        trusted_root_ca=noise_trusted_root_ca,
        verify_certificate_chain=not disable_noise_certificate_chain_verification,
        login_payload_config=WaLoginPayloadConfig(
            username=login_identity["username"],
            device=login_identity["device"],
            login_counter=credentials.login_counter or 0,
            connect_attempt_count=connect_attempt_count or 0,
            device_browser=device_browser,
            device_os_display_name=device_os_display_name,
            version_base=version_base,
        )
        if login_identity is not None
        else None,
        registration_payload_config=WaRegistrationPayloadConfig(
            registration_info=credentials.registration_info,
            signed_pre_key=credentials.signed_pre_key,
            device_browser=device_browser,
            device_os_display_name=device_os_display_name,
            device_os_version=device_os_version,
            require_full_sync=require_full_sync,
            version_base=version_base,
        )
        if login_identity is None
        else None,
    )
    kwargs: dict[str, Any] = {"noise": noise}
    if socket_options.url is not None:
        kwargs["url"] = socket_options.url
    if socket_options.urls is not None:
        kwargs["urls"] = socket_options.urls
    if socket_options.protocols is not None:
        kwargs["protocols"] = socket_options.protocols
    if socket_options.connect_timeout_ms is not None:
        kwargs["connect_timeout_ms"] = socket_options.connect_timeout_ms
    if socket_options.reconnect_interval_ms is not None:
        kwargs["reconnect_interval_ms"] = socket_options.reconnect_interval_ms
    if socket_options.timeout_interval_ms is not None:
        kwargs["timeout_interval_ms"] = socket_options.timeout_interval_ms
    if socket_options.max_reconnect_attempts is not None:
        kwargs["max_reconnect_attempts"] = socket_options.max_reconnect_attempts
    ws_proxy = getattr(socket_options, "proxy_ws", None)
    if ws_proxy is None:
        proxy_bag = getattr(socket_options, "proxy", None)
        if isinstance(proxy_bag, dict):
            ws_proxy = proxy_bag.get("ws", proxy_bag)
        elif proxy_bag is not None:
            ws_proxy = getattr(proxy_bag, "ws", proxy_bag)
    dispatcher = to_proxy_dispatcher(ws_proxy)
    if dispatcher is not None:
        kwargs["dispatcher"] = dispatcher
    agent = to_proxy_agent(ws_proxy)
    if agent is not None:
        kwargs["agent"] = agent
    return WaCommsConfig(**kwargs)


async def _create_fresh_credentials(
    signal_store: WaSignalStore, pre_key_store: WaPreKeyStore, logger: Logger
) -> WaAuthCredentials:
    logger.trace("creating fresh credentials")
    noise_key_pair = X25519.generate_key_pair()
    bundle = await create_and_store_initial_keys(signal_store, pre_key_store)
    registration_info = bundle["registrationInfo"]
    assert isinstance(registration_info, RegistrationInfo)
    signed_pre_key = bundle["signedPreKey"]
    assert isinstance(signed_pre_key, SignedPreKeyRecord)
    return WaAuthCredentials(
        noise_key_pair=noise_key_pair,
        registration_info=registration_info,
        signed_pre_key=signed_pre_key,
        server_has_pre_keys=False,
        adv_secret_key=random_bytes(32),
    )


async def _create_fresh_and_persist_credentials(
    auth_store: WaAuthStore,
    signal_store: WaSignalStore,
    pre_key_store: WaPreKeyStore,
    logger: Logger,
) -> WaAuthCredentials:
    credentials = await _create_fresh_credentials(signal_store, pre_key_store, logger)
    await auth_store.save(credentials)
    await _restore_signal_store(signal_store, pre_key_store, credentials)
    return credentials


async def _has_valid_signed_pre_key(
    logger: Logger, credentials: WaAuthCredentials
) -> bool:
    try:
        from zapy._crypto.core.keys import to_raw_pub_key, to_serialized_pub_key

        serialized = to_serialized_pub_key(credentials.signed_pre_key.key_pair.pub_key)
        valid = xeddsa_verify(
            to_raw_pub_key(credentials.registration_info.identity_key_pair.pub_key),
            serialized,
            credentials.signed_pre_key.signature,
        )
        logger.trace("signed pre-key validation completed", {"valid": valid})
        return valid
    except Exception as error:
        logger.warn(
            "signed pre-key validation failed with exception",
            {"message": str(to_error(error))},
        )
        return False


async def _restore_signal_store(
    signal_store: WaSignalStore,
    pre_key_store: WaPreKeyStore,
    credentials: WaAuthCredentials,
) -> None:
    await signal_store.set_registration_info(credentials.registration_info)
    await signal_store.set_signed_pre_key(credentials.signed_pre_key)
    await pre_key_store.set_server_has_pre_keys(credentials.server_has_pre_keys)
