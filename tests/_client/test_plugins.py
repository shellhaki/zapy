"""Port of ``src/client/plugins/__tests__/plugins.test.ts``."""

from __future__ import annotations

from typing import Any

import pytest

from zapy._client.plugins.define import define_wa_client_plugin
from zapy._client.plugins.install import (
    WaClientPluginInstallInput,
    install_wa_client_plugins,
)
from zapy._client.plugins.types import WaClientPluginContext
from zapy._infra.log import create_noop_logger


class _StubClient:
    def emit(self, *args: Any, **kwargs: Any) -> bool:
        return True

    def on(self, *args: Any, **kwargs: Any) -> "_StubClient":
        return self

    def off(self, *args: Any, **kwargs: Any) -> "_StubClient":
        return self

    def once(self, *args: Any, **kwargs: Any) -> "_StubClient":
        return self


def _input(**overrides: Any) -> WaClientPluginInstallInput:
    base: dict[str, Any] = {
        "options": {"store": {}, "sessionId": "x"},
        "logger": create_noop_logger(),
        "stores": {},
        "deps": {
            "lowLevelCoordinator": {
                "registerIncomingHandler": lambda registration: lambda: None,
                "registerIncomingStanzaFilter": lambda filter: lambda: None,
            }
        },
        "query_with_context": None,
    }
    base.update(overrides)
    return WaClientPluginInstallInput(**base)


def test_behavior_plugin_registers_without_exposing_client_property() -> None:
    handler_calls = 0

    def _setup(ctx: WaClientPluginContext) -> None:
        assert ctx.register_incoming_handler is not None
        ctx.register_incoming_handler({"tag": "message"})

    plugin = define_wa_client_plugin(id="counter", setup=_setup)

    client = _StubClient()
    install_wa_client_plugins(client, _input(), [plugin])
    assert not hasattr(client, "counter")
    assert handler_calls == 0


def test_expose_plugin_defines_value_on_client() -> None:
    api = {"value": 42}
    plugin = define_wa_client_plugin(id="api", expose_as="api", setup=lambda ctx: api)

    client = _StubClient()
    install_wa_client_plugins(client, _input(), [plugin])
    assert getattr(client, "api") is api


def test_expose_plugin_survives_dispose_and_reinstall_cycle() -> None:
    created = {"n": 0}

    def _setup(ctx: WaClientPluginContext) -> dict[str, int]:
        created["n"] += 1
        return {"n": created["n"]}

    plugin = define_wa_client_plugin(id="api", expose_as="api", setup=_setup)
    client = _StubClient()
    plugin_input = _input()

    dispose1 = install_wa_client_plugins(client, plugin_input, [plugin])
    assert getattr(client, "api") == {"n": 1}

    import asyncio

    asyncio.run(dispose1())
    assert getattr(client, "api", None) is None

    dispose2 = install_wa_client_plugins(client, plugin_input, [plugin])
    assert getattr(client, "api") == {"n": 2}

    asyncio.run(dispose2())


def test_expose_plugin_can_read_client_getter_during_dispose() -> None:
    import asyncio

    seen: dict[str, Any] = {"value": "unset"}
    api = {"value": 7}

    def _dispose(instance: Any, ctx: WaClientPluginContext) -> None:
        seen["value"] = getattr(ctx.client, "api", None)

    plugin = define_wa_client_plugin(
        id="api", expose_as="api", setup=lambda ctx: api, dispose=_dispose
    )
    client = _StubClient()
    dispose = install_wa_client_plugins(client, _input(), [plugin])

    asyncio.run(dispose())
    assert seen["value"] is api
    assert getattr(client, "api", None) is None


def test_install_rejects_duplicate_plugin_id() -> None:
    plugin = define_wa_client_plugin(id="dup", setup=lambda ctx: None)
    with pytest.raises(ValueError, match="duplicate wa client plugin id: dup"):
        install_wa_client_plugins(_StubClient(), _input(), [plugin, plugin])


def test_install_rejects_duplicate_expose_as() -> None:
    first = define_wa_client_plugin(id="a", expose_as="same", setup=lambda ctx: {})
    second = define_wa_client_plugin(id="b", expose_as="same", setup=lambda ctx: {})
    with pytest.raises(ValueError, match="duplicate wa client plugin exposeAs: same"):
        install_wa_client_plugins(_StubClient(), _input(), [first, second])


def test_install_rejects_expose_as_collision_with_client_member() -> None:
    plugin = define_wa_client_plugin(id="x", expose_as="emit", setup=lambda ctx: {})
    with pytest.raises(ValueError, match="collides with a reserved client member"):
        install_wa_client_plugins(_StubClient(), _input(), [plugin])


def test_plugin_dispose_runs_through_install_dispose_callback() -> None:
    import asyncio

    disposed = {"value": False}

    def _setup(ctx: WaClientPluginContext) -> None:
        assert ctx.register_dispose is not None

        def _on_dispose() -> None:
            disposed["value"] = True

        ctx.register_dispose(_on_dispose)

    plugin = define_wa_client_plugin(
        id="dispose-me",
        setup=_setup,
        dispose=lambda instance, ctx: disposed.update(value=True),
    )

    dispose_all = install_wa_client_plugins(_StubClient(), _input(), [plugin])
    assert disposed["value"] is False
    asyncio.run(dispose_all())
    assert disposed["value"] is True


def test_plugin_ctx_exposes_deps_and_register_delegates() -> None:
    import asyncio

    registered: dict[str, Any] = {}

    def _setup(ctx: WaClientPluginContext) -> None:
        assert ctx.deps is not None
        assert ctx.logger is not None
        assert ctx.options is not None
        assert ctx.stores is not None
        assert ctx.register_incoming_handler is not None
        ctx.register_incoming_handler({"tag": "notification", "handler": lambda: True})
        registered["tag"] = "notification"

    client = _StubClient()
    deps = {
        "lowLevelCoordinator": {
            "registerIncomingHandler": lambda registration: (
                lambda: registered.update(handler=registration)
            ),
            "registerIncomingStanzaFilter": lambda filter: lambda: None,
        }
    }
    plugin = define_wa_client_plugin(id="ctx-check", setup=_setup)
    dispose = install_wa_client_plugins(client, _input(deps=deps), [plugin])
    assert registered["tag"] == "notification"
    asyncio.run(dispose())
