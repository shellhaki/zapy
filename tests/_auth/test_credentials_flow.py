"""Port of the web-path ``credentials-flow.test.ts`` scenarios.

Mobile-transport cases are out of scope (mobile is an explicit non-goal);
the shared version-validation paths are covered through the web session.
"""

from __future__ import annotations

from typing import Any

import pytest

from zapy._auth.credentials_flow import (
    assert_valid_version,
    build_comms_config,
    load_or_create_credentials,
    persist_credentials,
)
from zapy._auth.types import WaAuthCredentials, WaAuthSocketOptions
from zapy._crypto.curves.types import SignalKeyPair
from zapy._crypto.curves.x25519 import X25519
from zapy._infra.log import create_noop_logger
from zapy._signal.types import RegistrationInfo, SignedPreKeyRecord
from zapy._store.memory import WaPreKeyMemoryStore, WaSignalMemoryStore


def _credentials() -> WaAuthCredentials:
    def pair(a: int, b: int) -> SignalKeyPair:
        return SignalKeyPair(pub_key=bytes([a]) * 32, priv_key=bytes([b]) * 32)

    return WaAuthCredentials(
        noise_key_pair=pair(1, 2),
        registration_info=RegistrationInfo(
            registration_id=10, identity_key_pair=pair(3, 4)
        ),
        signed_pre_key=SignedPreKeyRecord(
            key_id=5, key_pair=pair(6, 7), signature=bytes([8]) * 64, uploaded=False
        ),
        adv_secret_key=bytes([9]) * 32,
        me_jid="5511999999999:2@s.whatsapp.net",
        server_has_pre_keys=False,
    )


class _MemoryAuthStore:
    def __init__(self, current: WaAuthCredentials | None = None) -> None:
        self.current = current
        self.saves = 0

    async def load(self) -> WaAuthCredentials | None:
        return self.current

    async def save(self, credentials: WaAuthCredentials) -> None:
        self.current = credentials
        self.saves += 1

    async def clear(self) -> None:
        self.current = None


async def test_auth_flow_persists_and_restores_existing_credentials() -> None:
    credentials = _credentials()
    auth = _MemoryAuthStore(credentials)
    signal_store = WaSignalMemoryStore()
    pre_key_store = WaPreKeyMemoryStore()

    loaded = await load_or_create_credentials(
        logger=create_noop_logger(),
        auth_store=auth,
        signal_store=signal_store,
        pre_key_store=pre_key_store,
    )

    assert loaded.me_jid == credentials.me_jid
    await persist_credentials(
        logger=create_noop_logger(),
        auth_store=auth,
        signal_store=signal_store,
        pre_key_store=pre_key_store,
        credentials=loaded,
    )
    assert auth.current is not None
    assert auth.current.me_jid == credentials.me_jid


async def test_auth_flow_regenerates_on_invalid_signed_pre_key() -> None:
    bad = _credentials()
    bad.me_jid = None
    bad.signed_pre_key = SignedPreKeyRecord(
        key_id=5,
        key_pair=X25519.generate_key_pair(),
        signature=bytes(64),
        uploaded=False,
    )
    auth = _MemoryAuthStore(bad)
    loaded = await load_or_create_credentials(
        logger=create_noop_logger(),
        auth_store=auth,
        signal_store=WaSignalMemoryStore(),
        pre_key_store=WaPreKeyMemoryStore(),
    )
    assert loaded.registration_info.registration_id != 0
    assert auth.saves >= 1


async def test_build_comms_config_switches_login_and_registration_payloads() -> None:
    logger = create_noop_logger()
    version = "2.3000.1020607560"

    async def _dispatch(*args: Any, **kwargs: Any) -> None:
        return None

    proxy_ws = {"dispatch": _dispatch}
    login_config = await build_comms_config(
        logger,
        _credentials(),
        WaAuthSocketOptions(
            url="wss://web.whatsapp.com/ws/chat",
            urls=["wss://backup"],
            connect_timeout_ms=10,
            reconnect_interval_ms=20,
            timeout_interval_ms=30,
            max_reconnect_attempts=40,
            proxy_ws=proxy_ws,
        ),
        device_browser="Chrome",
        device_os_display_name="Windows",
        require_full_sync=False,
        version=version,
    )

    assert login_config.noise.is_registered is True
    assert login_config.noise.login_payload_config is not None
    assert login_config.noise.registration_payload_config is None
    assert login_config.noise.login_payload_config.version_base == version
    assert login_config.dispatcher is proxy_ws
    assert login_config.agent is None

    unregistered = _credentials()
    unregistered.me_jid = None
    registration_config = await build_comms_config(
        logger,
        unregistered,
        WaAuthSocketOptions(url="wss://web.whatsapp.com/ws/chat"),
        device_browser="Chrome",
        device_os_display_name="Windows",
        require_full_sync=True,
        version=version,
    )
    assert registration_config.noise.is_registered is False
    assert registration_config.noise.registration_payload_config is not None
    assert registration_config.noise.login_payload_config is None


async def test_build_comms_config_resolves_async_version_once() -> None:
    calls = 0

    async def resolver() -> str:
        nonlocal calls
        calls += 1
        return "2.3000.9999999"

    config = await build_comms_config(
        create_noop_logger(),
        _credentials(),
        WaAuthSocketOptions(url="wss://web.whatsapp.com/ws/chat"),
        device_browser="Chrome",
        device_os_display_name="Linux",
        require_full_sync=False,
        version=resolver,
    )
    assert calls == 1
    assert config.noise.login_payload_config is not None
    assert config.noise.login_payload_config.version_base == "2.3000.9999999"


async def test_build_comms_config_rejects_non_string_version_resolver() -> None:
    def resolver() -> Any:
        return None

    with pytest.raises(
        ValueError, match="version resolver returned a non-string value"
    ):
        await build_comms_config(
            create_noop_logger(),
            _credentials(),
            WaAuthSocketOptions(url="wss://web.whatsapp.com/ws/chat"),
            require_full_sync=False,
            version=resolver,
        )


async def test_build_comms_config_rejects_bad_web_versions() -> None:
    for bad in ("2.3000.1.2.3.4", "2.3000", "abc"):
        with pytest.raises(ValueError, match="web session requires"):
            await build_comms_config(
                create_noop_logger(),
                _credentials(),
                WaAuthSocketOptions(url="wss://web.whatsapp.com/ws/chat"),
                require_full_sync=False,
                version=bad,
            )


def test_assert_valid_version_accepts_web_shapes() -> None:
    assert_valid_version("2.3000.1040229458", False)
    assert_valid_version("2.3000.1040229458.1.2", False)
    with pytest.raises(ValueError, match="web session requires"):
        assert_valid_version("2.3000.1.2.3.4", False)
