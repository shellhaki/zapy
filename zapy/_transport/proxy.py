"""Proxy transport narrowing (subset of ``src/transport/proxy.ts``).

Only the dispatcher/agent shape guards used by the comms config live here;
TCP CONNECT tunneling and endpoint resolution land with the proxy layer.
"""

from __future__ import annotations

from typing import Any


def is_proxy_dispatcher(value: object) -> bool:
    """``True`` for undici-style proxy dispatchers (has a ``dispatch`` method)."""
    if isinstance(value, dict):
        return callable(value.get("dispatch"))
    return callable(getattr(value, "dispatch", None))


def is_proxy_agent(value: object) -> bool:
    """``True`` for Node http.Agent-style proxies (has an ``addRequest`` method)."""
    return hasattr(value, "addRequest") and callable(getattr(value, "addRequest"))


def to_proxy_dispatcher(proxy: Any | None) -> Any | None:
    """Narrow ``proxy`` to a dispatcher, or ``None``."""
    if proxy is None or not is_proxy_dispatcher(proxy):
        return None
    return proxy


def to_proxy_agent(proxy: Any | None) -> Any | None:
    """Narrow ``proxy`` to an agent, or ``None``."""
    if proxy is None or not is_proxy_agent(proxy):
        return None
    return proxy
