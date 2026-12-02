"""Client core tests (mirrors the WaClient-scoped cases of
``src/client/__tests__/client.test.ts``).

Only cases whose dependencies are ported run here: proxy validation,
default option resolution, ``_clear_stored_state`` ordering and the
coordinator getters. Cases needing sibling coordinators, auth, persistence
or history-sync runners are listed as unresolved in the handoff.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast

import pytest

from zapy._client.client import WaClient
from zapy._client.factory import resolve_wa_client_base
from zapy._client.types import (
    WaAddonOptions,
    WaClientOptions,
    WaHistorySyncOptions,
    WaLogoutStoreClearOptions,
)
from zapy._infra.log import create_noop_logger
from zapy._protocol import defaults as _defaults


def _make_options(**overrides: Any) -> WaClientOptions:
    store = SimpleNamespace(session=lambda session_id: SimpleNamespace())
    overrides.setdefault("session_id", "session")
    return WaClientOptions(store=cast(Any, store), **overrides)


def test_resolve_base_rejects_invalid_proxy_transport_shapes() -> None:
    invalid_ws = _make_options(proxy={"ws": {}})
    with pytest.raises(ValueError, match=r"proxy\.ws"):
        resolve_wa_client_base(invalid_ws, create_noop_logger())
    invalid_upload = _make_options(proxy={"mediaUpload": {}})
    with pytest.raises(ValueError, match=r"proxy\.mediaUpload"):
        resolve_wa_client_base(invalid_upload, create_noop_logger())


def test_resolve_base_rejects_invalid_proxy_root_shapes() -> None:
    with pytest.raises(ValueError, match="proxy must be an object"):
        resolve_wa_client_base(
            _make_options(proxy=cast(Any, True)), create_noop_logger()
        )
    with pytest.raises(ValueError, match="proxy must be an object"):
        resolve_wa_client_base(
            _make_options(proxy=cast(Any, ["http://proxy"])),
            create_noop_logger(),
        )


class _Agent:
    def addRequest(self) -> None:
        return None


def test_resolve_base_accepts_proxy_agent_shapes() -> None:
    options = _make_options(
        proxy={
            "ws": _Agent(),
            "mediaUpload": _Agent(),
            "mediaDownload": _Agent(),
        }
    )
    resolve_wa_client_base(options, create_noop_logger())


def test_resolve_base_rejects_blank_session_id() -> None:
    with pytest.raises(ValueError, match="sessionId must be a non-empty string"):
        resolve_wa_client_base(_make_options(session_id="   "), create_noop_logger())


def test_resolve_base_applies_protocol_defaults() -> None:
    base = resolve_wa_client_base(_make_options(), create_noop_logger())
    assert base.options.session_id == "session"
    assert list(base.options.urls or []) == list(_defaults.CHAT_SOCKET_URLS)
    assert base.options.iq_timeout_ms == _defaults.IQ_TIMEOUT_MS
    assert base.options.node_query_timeout_ms == _defaults.NODE_QUERY_TIMEOUT_MS
    assert base.options.message_max_attempts == 3
    assert base.options.message_retry_delay_ms == 750


def test_default_option_resolution() -> None:
    opts = _make_options()
    assert (opts.addons is None or opts.addons.auto_decrypt is not False) is True
    assert (opts.history is None or opts.history.enabled is not False) is True
    assert bool(opts.mark_online_on_connect) is False

    opted_out = _make_options(
        addons=WaAddonOptions(auto_decrypt=False),
        history=WaHistorySyncOptions(enabled=False),
        mark_online_on_connect=True,
    )
    assert (
        opted_out.addons is None or opted_out.addons.auto_decrypt is not False
    ) is False
    assert (
        opted_out.history is None or opted_out.history.enabled is not False
    ) is False
    assert bool(opted_out.mark_online_on_connect) is True


def _clear_harness(
    logout_store_clear: WaLogoutStoreClearOptions | None = None,
) -> tuple[Any, list[str]]:
    cleared: list[str] = []

    async def _mark(name: str) -> None:
        cleared.append(name)

    async def _destroy(_timeout: Any) -> dict[str, int]:
        return {"remaining": 0}

    fake = SimpleNamespace(
        _options=SimpleNamespace(logout_store_clear=logout_store_clear),
        _pause_incoming_events_and_wait_drain=lambda: _noop_coro(),
        _write_behind=SimpleNamespace(destroy=_destroy),
        _logger=create_noop_logger(),
        _deps=SimpleNamespace(
            receipt_queue=SimpleNamespace(take=lambda: []),
            auth_client=SimpleNamespace(clear_stored_credentials=lambda: _mark("auth")),
        ),
        _stores=SimpleNamespace(
            **{
                name: SimpleNamespace(clear=(lambda n: lambda: _mark(n))(name))
                for name in (
                    "app_state",
                    "contacts",
                    "messages",
                    "message_secret",
                    "group_metadata",
                    "device_list",
                    "retry",
                    "signal",
                    "pre_key",
                    "session",
                    "identity",
                    "sender_key",
                    "threads",
                    "privacy_token",
                )
            }
        ),
    )
    return fake, cleared


async def _noop_coro() -> None:
    return None


async def test_clear_stored_state_preserves_mailbox_by_default() -> None:
    fake, cleared = _clear_harness()
    await WaClient._clear_stored_state(cast(Any, fake))
    assert cleared == [
        "auth",
        "app_state",
        "message_secret",
        "group_metadata",
        "device_list",
        "retry",
        "signal",
        "pre_key",
        "session",
        "identity",
        "sender_key",
        "privacy_token",
    ]


async def test_clear_stored_state_wipes_mailbox_when_opted_in() -> None:
    fake, cleared = _clear_harness(
        WaLogoutStoreClearOptions(messages=True, threads=True, contacts=True)
    )
    await WaClient._clear_stored_state(cast(Any, fake))
    assert "messages" in cleared
    assert "threads" in cleared
    assert "contacts" in cleared


async def test_clear_stored_state_respects_domain_toggles() -> None:
    fake, cleared = _clear_harness(
        WaLogoutStoreClearOptions(
            auth=False, app_state=False, retry=False, privacy_token=False
        )
    )
    await WaClient._clear_stored_state(cast(Any, fake))
    assert cleared == [
        "message_secret",
        "group_metadata",
        "device_list",
        "signal",
        "pre_key",
        "session",
        "identity",
        "sender_key",
    ]


def test_client_exposes_coordinator_getters() -> None:
    chat_coordinator = SimpleNamespace(flush_mutations=lambda: None)
    group_coordinator = SimpleNamespace(query_group_metadata=lambda: None)
    privacy_coordinator = SimpleNamespace(get_privacy_settings=lambda: None)
    client = WaClient.__new__(WaClient)
    object.__setattr__(
        client,
        "_deps",
        SimpleNamespace(
            chat_coordinator=chat_coordinator,
            group_coordinator=group_coordinator,
            privacy_coordinator=privacy_coordinator,
        ),
    )
    assert client.chat is chat_coordinator
    assert client.group is group_coordinator
    assert client.privacy is privacy_coordinator
