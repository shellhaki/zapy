"""Client plugin surface (mirrors ``src/client/plugins/``)."""

from __future__ import annotations

from zapy._client.plugins.define import define_wa_client_plugin
from zapy._client.plugins.install import (
    WaClientPluginInstallInput,
    install_wa_client_plugins,
)
from zapy._client.plugins.types import (
    WaClientPluginContext,
    WaClientPluginDefinition,
    is_wa_client_expose_plugin_definition,
)

__all__: list[str] = [
    "WaClientPluginContext",
    "WaClientPluginDefinition",
    "WaClientPluginInstallInput",
    "define_wa_client_plugin",
    "install_wa_client_plugins",
    "is_wa_client_expose_plugin_definition",
]
