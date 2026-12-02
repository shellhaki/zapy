"""Plugin registration types (mirrors ``src/client/plugins/types.ts``)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any


@dataclass
class WaLowLevelCoordinatorRef:
    """Structural low-level coordinator hooks used by plugins."""

    register_incoming_handler: Callable[[Any], Callable[[], None]]
    register_incoming_stanza_filter: Callable[[Any], Callable[[], None]]


@dataclass
class WaClientPluginContext:
    """Host context passed to every plugin ``setup`` (mirrors the TS interface).

    ``client``, ``stores`` and ``deps`` are intentionally untyped: they reach
    into the full client graph owned by other workers.
    """

    client: Any
    options: dict[str, Any]
    logger: Any
    stores: Any
    deps: Any
    emit: Callable[..., bool] | None = None
    on: Any = None
    off: Any = None
    once: Any = None
    query_with_context: Callable[..., Awaitable[Any]] | None = None
    register_incoming_handler: Callable[[Any], Callable[[], None]] | None = None
    register_incoming_stanza_filter: Callable[[Any], Callable[[], None]] | None = None
    register_dispose: Callable[[Callable[[], Any]], None] | None = None


@dataclass
class WaClientPluginDefinition:
    """Runtime plugin registration (mirrors ``WaClientPluginDefinition``)."""

    id: str
    setup: Callable[[WaClientPluginContext], Any]
    expose_as: str | None = None
    dispose: Callable[[Any, WaClientPluginContext], Any] | None = None
    extra: dict[str, Any] = field(default_factory=dict)


def is_wa_client_expose_plugin_definition(
    plugin: WaClientPluginDefinition,
) -> bool:
    """Return whether the plugin exposes a value on the client."""
    return plugin.expose_as is not None and len(plugin.expose_as) > 0


__all__: list[str] = [
    "WaClientPluginContext",
    "WaClientPluginDefinition",
    "WaLowLevelCoordinatorRef",
    "is_wa_client_expose_plugin_definition",
]
