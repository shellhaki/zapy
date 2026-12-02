"""Plugin definition helper (mirrors ``src/client/plugins/define.ts``)."""

from __future__ import annotations

from typing import Any, Callable

from zapy._client.plugins.types import WaClientPluginContext, WaClientPluginDefinition


def define_wa_client_plugin(
    *,
    id: str,
    setup: Callable[[WaClientPluginContext], Any],
    dispose: Callable[[Any, WaClientPluginContext], Any]
    | Callable[[WaClientPluginContext], Any]
    | None = None,
    expose_as: str | None = None,
) -> WaClientPluginDefinition:
    """Type-safe helper for authoring plugin definitions.

    Behavior plugins only run side effects; expose plugins (``expose_as`` set)
    return the value published at ``client.<expose_as>``. A behavior-style
    ``dispose`` taking only the context is adapted to the two-argument form.
    """
    adapted: Callable[[Any, WaClientPluginContext], Any] | None = None
    if dispose is not None:
        if expose_as is not None:
            adapted = dispose  # type: ignore[assignment]
        else:

            def _adapt(
                _instance: Any,
                ctx: WaClientPluginContext,
                _dispose: Callable[[Any], Any] = dispose,  # type: ignore[assignment]
            ) -> Any:
                return _dispose(ctx)

            adapted = _adapt
    return WaClientPluginDefinition(
        id=id, setup=setup, expose_as=expose_as, dispose=adapted
    )


__all__: list[str] = ["define_wa_client_plugin"]
