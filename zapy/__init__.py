"""zapy: WhatsApp Web client library for Python.

Simple asyncio API for AI agents, focused on ease and performance.

This module is the ONLY public surface: :class:`Client`, the
:mod:`zapy.events` / :mod:`zapy.errors` / :mod:`zapy.jid` helpers, and the
sibling ``zapy.stores`` names (re-exported lazily so ``import zapy`` never
hard-requires the sibling persistence backends).

Example:
    ```python
    from zapy import Client

    client = Client()

    @client.on("message")
    async def on_message(msg):
        if msg.text == "ping":
            await msg.reply("pong")

    client.run()
    ```
"""

from __future__ import annotations

from typing import Any

from zapy import errors, events, jid
from zapy.client import Client

__version__ = "0.0.0"

__all__ = ["Client", "errors", "events", "jid", "__version__"]


def __getattr__(name: str) -> Any:
    """Lazily re-export the sibling ``zapy.stores`` names.

    The public stores package (``SqliteStore``, ``MemoryStore``, ...)
    is owned by a sibling worker; until it lands, accessing those names
    raises :class:`AttributeError`.
    """
    if name.startswith("_"):
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib

    try:
        stores = importlib.import_module("zapy.stores")
    except ImportError as exc:
        raise AttributeError(
            f"module {__name__!r} has no attribute {name!r} "
            "(zapy.stores is not landed yet)"
        ) from exc
    try:
        return getattr(stores, name)
    except AttributeError as exc:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from exc
