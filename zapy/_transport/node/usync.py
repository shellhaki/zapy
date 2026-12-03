"""Usync helpers (mirrors ``src/transport/node/usync.ts``)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from zapy._infra.log import Logger
from zapy._transport.node.helpers import create_node_id_generator

WaUsyncSidGenerator = Callable[[], Awaitable[str]]
"""Zero-arg async SID generator for usync IQs."""


def create_usync_sid_generator() -> WaUsyncSidGenerator:
    """Create a SID generator backed by the node id generator."""
    generator = create_node_id_generator()

    async def next_sid() -> str:
        return generator.next()

    return next_sid


def log_usync_protocol_errors(
    envelope_errors: dict[str, Any], logger: Logger, context: str
) -> None:
    """Log each protocol error in a usync result envelope."""
    for protocol, error in envelope_errors.items():
        logger.warn(
            "usync protocol error",
            {"protocol": protocol, "error": error, "context": context},
        )
