"""LLM agent example: wire a message handler to an injected LLM callable.

The handler factory takes any ``(str) -> str`` function — sync or async —
so you can plug in your own model call without changing bot code::

    python examples/llm_agent.py --llm echo
    python examples/llm_agent.py --llm reverse --store sqlite

The bundled ``--llm`` choices are offline stubs for smoke-testing the
wiring; replace :func:`build_llm` with your real LLM call.
"""

from __future__ import annotations

import argparse
import inspect
from collections.abc import Awaitable, Callable

from zapy import Client
from zapy.events import Message
from zapy.stores import MemoryStore, SqliteStore

LlmCallable = Callable[[str], "str | Awaitable[str]"]
"""A chat-model call: prompt in, reply out (sync or async)."""


def reverse_stub(prompt: str) -> str:
    """Reverse-text stub used by the ``--llm reverse`` smoke mode.

    Example:
        >>> reverse_stub("abc")
        'cba'
    """
    return prompt[::-1]


def create_llm_handler(
    llm: LlmCallable,
    *,
    system_prompt: str = "",
) -> Callable[[Message], Awaitable[None]]:
    """Build a ``message`` handler that answers via ``llm``.

    The handler ignores empty texts and our own outgoing messages, awaits
    sync or async LLM callables, and replies with the model text.

    Example:
        >>> import asyncio
        >>> from types import SimpleNamespace
        >>> sent = []
        >>> async def reply(text): sent.append(text)
        >>> handler = create_llm_handler(lambda prompt: prompt.upper())
        >>> msg = SimpleNamespace(text="hello", from_me=False, reply=reply)
        >>> asyncio.run(handler(msg))  # type: ignore[arg-type]
        >>> sent
        ['HELLO']
    """

    async def on_message(msg: Message) -> None:
        text = msg.text or ""
        if not text or msg.from_me:
            return
        prompt = f"{system_prompt}\n{msg.text}" if system_prompt else msg.text or ""
        reply = llm(prompt)
        if inspect.isawaitable(reply):
            reply = await reply
        await msg.reply(str(reply))

    return on_message


def build_parser() -> argparse.ArgumentParser:
    """Build the ``llm_agent`` command-line parser.

    Example:
        >>> parser = build_parser()
        >>> parser.parse_args(["--llm", "reverse"]).llm
        'reverse'
    """
    parser = argparse.ArgumentParser(
        description="Answer every message with an injected LLM callable.",
    )
    parser.add_argument(
        "--llm",
        choices=("echo", "reverse", "upper"),
        default="echo",
        help="offline stub to stand in for a real model call.",
    )
    parser.add_argument(
        "--system-prompt",
        default="",
        help="prefix prepended to every prompt (shows prompt shaping).",
    )
    parser.add_argument(
        "--store",
        choices=("memory", "sqlite"),
        default="memory",
        help="auth/session backend to use (default: memory).",
    )
    parser.add_argument(
        "--store-path",
        default="./.zapy/llm-agent.sqlite",
        help="file path for the sqlite backend.",
    )
    return parser


def build_llm(name: str) -> LlmCallable:
    """Return the offline stub callable selected by ``--llm``.

    Example:
        >>> build_llm("upper")("ab")
        'AB'
    """
    if name == "reverse":
        return reverse_stub
    if name == "upper":
        return lambda prompt: prompt.upper()
    return lambda prompt: prompt


def main() -> None:
    """Parse args, wire the LLM handler, and run the client.

    Runs ``client.run()`` (blocking, handles Ctrl+C); press Ctrl+C to stop.
    """
    args = build_parser().parse_args()
    store = SqliteStore(args.store_path) if args.store == "sqlite" else MemoryStore()
    client = Client(store=store)

    client.on(
        "message",
        create_llm_handler(build_llm(args.llm), system_prompt=args.system_prompt),
    )

    client.run()


if __name__ == "__main__":
    main()
