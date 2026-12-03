"""Echo bot example: reply ``pong`` to every ``ping`` message.

This is the target experience from ``spec/purpose.md`` — a complete
WhatsApp bot in under ten lines::

    python examples/echo_bot.py
    python examples/echo_bot.py --store sqlite --store-path ./.zapy/echo.sqlite

The ``--store`` flag selects the auth/session backend (in-memory by
default, so nothing is written to disk unless you ask).
"""

from __future__ import annotations

import argparse

from zapy import Client
from zapy.events import Message
from zapy.stores import JsonFileStore, MemoryStore, SqliteStore


def build_parser() -> argparse.ArgumentParser:
    """Build the ``echo_bot`` command-line parser.

    Example:
        >>> parser = build_parser()
        >>> parser.parse_args([]).store
        'memory'
    """
    parser = argparse.ArgumentParser(
        description="Reply pong to every ping (zapy echo bot).",
    )
    parser.add_argument(
        "--store",
        choices=("memory", "sqlite", "json"),
        default="memory",
        help="auth/session backend to use (default: memory).",
    )
    parser.add_argument(
        "--store-path",
        default="./.zapy/echo-bot.sqlite",
        help="file path for the sqlite/json backends.",
    )
    return parser


def build_store(kind: str, path: str) -> MemoryStore | SqliteStore | JsonFileStore:
    """Build the facade store for ``kind`` (``memory``/``sqlite``/``json``).

    Example:
        >>> isinstance(build_store("memory", ""), MemoryStore)
        True
    """
    if kind == "sqlite":
        return SqliteStore(path)
    if kind == "json":
        return JsonFileStore(path)
    return MemoryStore()


async def handle_echo(msg: Message) -> None:
    """Reply ``pong`` when a message says ``ping``.

    Example:
        >>> import asyncio
        >>> from types import SimpleNamespace
        >>> sent = []
        >>> async def reply(text): sent.append(text)
        >>> msg = SimpleNamespace(text="ping", reply=reply)
        >>> asyncio.run(handle_echo(msg))  # type: ignore[arg-type]
        >>> sent
        ['pong']
    """
    if msg.text == "ping":
        await msg.reply("pong")


def main() -> None:
    """Parse args, register the echo handler, and run the client.

    Runs ``client.run()`` (blocking, handles Ctrl+C); press Ctrl+C to stop.
    """
    args = build_parser().parse_args()
    client = Client(store=build_store(args.store, args.store_path))

    @client.on("message")
    async def on_message(msg: Message) -> None:
        await handle_echo(msg)

    client.run()


if __name__ == "__main__":
    main()
