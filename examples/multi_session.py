"""Multi-session example: run several ``Client`` instances in one process.

Each ``--sessions`` id gets its own facade client (and its own SQLite
file), all sharing one ``asyncio`` event loop via :func:`asyncio.gather`::

    python examples/multi_session.py --sessions alice bob
    python examples/multi_session.py --sessions alice bob --llm reverse

Every session answers ``ping`` with ``pong`` and otherwise delegates to
the selected ``--llm`` stub (offline; no credentials, no network).
"""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Awaitable, Callable

from zapy import Client
from zapy.events import Message
from zapy.stores import SqliteStore


def build_parser() -> argparse.ArgumentParser:
    """Build the ``multi_session`` command-line parser.

    Example:
        >>> parser = build_parser()
        >>> parser.parse_args(["--sessions", "a", "b"]).sessions
        ['a', 'b']
    """
    parser = argparse.ArgumentParser(
        description="Run one echo/LLM client per session id in one process.",
    )
    parser.add_argument(
        "--sessions",
        nargs="+",
        default=["alice", "bob"],
        help="session ids to run (one Client per id).",
    )
    parser.add_argument(
        "--llm",
        choices=("echo", "reverse", "upper"),
        default="echo",
        help="offline stub for non-ping messages.",
    )
    parser.add_argument(
        "--store-dir",
        default="./.zapy",
        help="directory holding one SQLite file per session.",
    )
    return parser


def _stub_llm(name: str) -> Callable[[str], Awaitable[str]]:
    """Offline stub callable selected by ``--llm`` (no network).

    Example:
        >>> import asyncio
        >>> asyncio.run(_stub_llm("upper")("ab"))
        'AB'
    """

    async def call(prompt: str) -> str:
        if name == "reverse":
            return prompt[::-1]
        if name == "upper":
            return prompt.upper()
        return prompt

    return call


def build_session_handler(llm_name: str) -> Callable[[Message], Awaitable[None]]:
    """Build the per-session handler: ping/pong plus the LLM stub.

    Example:
        >>> import asyncio
        >>> from types import SimpleNamespace
        >>> sent = []
        >>> async def reply(text): sent.append(text)
        >>> handler = build_session_handler("echo")
        >>> msg = SimpleNamespace(text="ping", from_me=False, reply=reply)
        >>> asyncio.run(handler(msg))  # type: ignore[arg-type]
        >>> sent
        ['pong']
    """
    llm = _stub_llm(llm_name)

    async def on_message(msg: Message) -> None:
        if msg.text == "ping":
            await msg.reply("pong")
            return
        text = msg.text or ""
        if not text or msg.from_me:
            return
        await msg.reply(await llm(text))

    return on_message


async def run_session(session_id: str, store_dir: str, llm_name: str) -> None:
    """Run one session until cancelled (context-manager lifecycle)."""
    async with Client(
        session=session_id,
        store=SqliteStore(f"{store_dir}/{session_id}.sqlite"),
    ) as client:
        client.on("message", build_session_handler(llm_name))
        await asyncio.Event().wait()  # run until cancelled


async def amain(session_ids: list[str], store_dir: str, llm_name: str) -> None:
    """Run every session concurrently; Ctrl+C stops them all."""
    await asyncio.gather(
        *(run_session(sid, store_dir, llm_name) for sid in session_ids)
    )


def main() -> None:
    """Parse args and run all sessions on one event loop."""
    args = build_parser().parse_args()
    asyncio.run(amain(args.sessions, args.store_dir, args.llm))


if __name__ == "__main__":
    main()
