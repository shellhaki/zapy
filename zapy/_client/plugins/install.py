"""Plugin installation (mirrors ``src/client/plugins/install.ts``).

The per-client registry is stored as an attribute on the client object (the
TS code uses a ``Symbol`` key). Plain ``dict`` clients cannot carry
attributes, so those fall back to a process-wide id-keyed registry.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Coroutine
from dataclasses import dataclass, field
from typing import Any

from zapy._client.plugins.types import (
    WaClientPluginContext,
    WaClientPluginDefinition,
    is_wa_client_expose_plugin_definition,
)
from zapy._util.primitives import to_error

_logger = logging.getLogger("zapy._client.plugins")

_REGISTRY_ATTR: str = "_zapy_plugin_registry"

_fallback_registries: dict[int, _PluginRegistry] = {}


@dataclass
class WaClientPluginInstallInput:
    """Installation inputs (mirrors ``WaClientPluginInstallInput``)."""

    options: dict[str, Any]
    logger: Any
    stores: Any
    deps: Any
    query_with_context: Callable[..., Awaitable[Any]] | None = None


@dataclass
class _PluginRegistry:
    instances: dict[str, Any] = field(default_factory=dict)
    exposed_defined: set[str] = field(default_factory=set)


def _get_registry(client: Any) -> _PluginRegistry:
    try:
        existing = getattr(client, _REGISTRY_ATTR, None)
        if isinstance(existing, _PluginRegistry):
            return existing
        registry = _PluginRegistry()
        setattr(client, _REGISTRY_ATTR, registry)
        return registry
    except (AttributeError, TypeError):
        key = id(client)
        existing = _fallback_registries.get(key)
        if existing is None:
            existing = _PluginRegistry()
            _fallback_registries[key] = existing
        return existing


def _child_logger(logger: Any, plugin_id: str) -> Any:
    child = getattr(logger, "child", None)
    if callable(child):
        try:
            return child({"plugin": plugin_id})
        except TypeError:
            return logger
    return logger


def _coordinator_hooks(deps: Any) -> dict[str, Any]:
    coordinator: Any = None
    if isinstance(deps, dict):
        coordinator = deps.get("lowLevelCoordinator", deps.get("low_level_coordinator"))
    else:
        coordinator = getattr(deps, "low_level_coordinator", None)
    if coordinator is None:
        return {
            "register_incoming_handler": None,
            "register_incoming_stanza_filter": None,
        }
    if isinstance(coordinator, dict):
        return {
            "register_incoming_handler": coordinator.get(
                "register_incoming_handler",
                coordinator.get("registerIncomingHandler"),
            ),
            "register_incoming_stanza_filter": coordinator.get(
                "register_incoming_stanza_filter",
                coordinator.get("registerIncomingStanzaFilter"),
            ),
        }
    return {
        "register_incoming_handler": getattr(
            coordinator, "register_incoming_handler", None
        ),
        "register_incoming_stanza_filter": getattr(
            coordinator, "register_incoming_stanza_filter", None
        ),
    }


def _has_member(client: Any, name: str) -> bool:
    if isinstance(client, dict):
        return name in client
    return hasattr(client, name)


def _publish_exposed(
    client: Any, registry: _PluginRegistry, name: str, value: Any
) -> None:
    registry.instances[name] = value
    try:
        setattr(client, name, value)
    except (AttributeError, TypeError):
        if isinstance(client, dict):
            client[name] = value


def _unpublish_exposed(client: Any, registry: _PluginRegistry, name: str) -> None:
    registry.instances.pop(name, None)
    try:
        current = getattr(client, name, None)
        if current is not None or _has_member(client, name):
            try:
                delattr(client, name)
            except (AttributeError, TypeError):
                pass
    except (AttributeError, TypeError):
        pass
    if isinstance(client, dict):
        client.pop(name, None)


def install_wa_client_plugins(
    client: Any,
    input: WaClientPluginInstallInput,
    plugins: list[WaClientPluginDefinition],
) -> Callable[[], Coroutine[Any, Any, None]]:
    """Install ``plugins`` on ``client``; returns an async dispose function.

    Safe to call again after dispose to reinstall the same plugins on
    reconnect. Raises on duplicate ``id`` / ``exposeAs`` values and when an
    ``exposeAs`` name collides with a reserved client member.
    """
    registry = _get_registry(client)
    seen_ids: set[str] = set()
    seen_expose_as: set[str] = set()
    dispose_callbacks: list[Callable[[], Any]] = []

    def register_dispose(fn: Callable[[], Any]) -> None:
        dispose_callbacks.append(fn)

    hooks = _coordinator_hooks(input.deps)

    for plugin in plugins:
        if plugin.id in seen_ids:
            raise ValueError(f"duplicate wa client plugin id: {plugin.id}")
        seen_ids.add(plugin.id)

        ctx = WaClientPluginContext(
            client=client,
            options=input.options,
            logger=_child_logger(input.logger, plugin.id),
            stores=input.stores,
            deps=input.deps,
            emit=getattr(client, "emit", None),
            on=getattr(client, "on", None),
            off=getattr(client, "off", None),
            once=getattr(client, "once", None),
            query_with_context=input.query_with_context,
            register_incoming_handler=hooks["register_incoming_handler"],
            register_incoming_stanza_filter=hooks["register_incoming_stanza_filter"],
            register_dispose=register_dispose,
        )

        if is_wa_client_expose_plugin_definition(plugin):
            expose_as = plugin.expose_as or ""
            if expose_as in seen_expose_as:
                raise ValueError(f"duplicate wa client plugin exposeAs: {expose_as}")
            seen_expose_as.add(expose_as)

            if expose_as not in registry.exposed_defined:
                if _has_member(client, expose_as):
                    raise ValueError(
                        f'wa client plugin exposeAs "{expose_as}" collides '
                        "with a reserved client member"
                    )
                registry.exposed_defined.add(expose_as)

            instance = plugin.setup(ctx)
            _publish_exposed(client, registry, expose_as, instance)

            # Registered first so the reversed dispose order runs the
            # plugin dispose (which may still read the getter) before the
            # slot is cleared, mirroring the TS ordering.
            def _clear(
                _r: _PluginRegistry = registry,
                _c: Any = client,
                _n: str = expose_as,
            ) -> None:
                _unpublish_exposed(_c, _r, _n)

            register_dispose(_clear)
            if plugin.dispose is not None:
                dispose_fn = plugin.dispose
                plugin_ctx = ctx

                def _dispose_exposed(
                    _fn: Any = dispose_fn,
                    _inst: Any = instance,
                    _ctx: Any = plugin_ctx,
                ) -> Any:
                    return _fn(_inst, _ctx)

                register_dispose(_dispose_exposed)
        else:
            plugin.setup(ctx)
            if plugin.dispose is not None:
                dispose_fn = plugin.dispose
                plugin_ctx = ctx

                def _dispose_behavior(
                    _fn: Any = dispose_fn, _ctx: Any = plugin_ctx
                ) -> Any:
                    return _fn(None, _ctx)

                register_dispose(_dispose_behavior)

    async def dispose_all() -> None:
        for callback in reversed(dispose_callbacks):
            try:
                result = callback()
                if isinstance(result, Awaitable):
                    await result
            except Exception as error:
                warn = getattr(input.logger, "warn", None)
                if callable(warn):
                    try:
                        warn(
                            "wa client plugin dispose failed",
                            {"message": str(to_error(error))},
                        )
                        continue
                    except TypeError:
                        pass
                _logger.warning("wa client plugin dispose failed: %s", error)

    return dispose_all


__all__: list[str] = ["WaClientPluginInstallInput", "install_wa_client_plugins"]
