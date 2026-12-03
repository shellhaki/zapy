"""Low-level coordinator (mirrors ``WaLowLevelCoordinator``).

Raw escape hatch: send nodes, issue IQs, and register custom incoming-node
handlers/filters. Receipt-send failures on a dead socket are buffered to the
receipt queue and logged instead of thrown.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Protocol

from zapy._client.connection.receipt_queue import WaReceiptQueue
from zapy._infra.log import Logger
from zapy._transport.types import BinaryNode
from zapy._util.primitives import to_error

# Verbatim ``src/protocol/defaults.ts`` (lands with the protocol layer).
IQ_TIMEOUT_MS: float = 15_000


class WaNodeOrchestratorLike(Protocol):
    """Orchestrator surface used by the low-level coordinator."""

    async def send_node(self, node: BinaryNode) -> None: ...
    async def query(
        self, node: BinaryNode, timeout_ms: float, use_system_id: bool = False
    ) -> BinaryNode: ...


class WaIncomingNodeCoordinatorLike(Protocol):
    """Incoming-node surface used by the low-level coordinator."""

    def register_incoming_handler(self, registration: object) -> Callable[[], None]: ...
    def unregister_incoming_handler(self, registration: object) -> bool: ...
    def register_incoming_stanza_filter(self, filter: object) -> Callable[[], None]: ...


class WaLowLevelCoordinator(Protocol):
    """Raw stanza surface: send, query, and handler registration."""

    async def send_node(self, node: BinaryNode) -> None: ...
    async def query(
        self,
        node: BinaryNode,
        timeout_ms: float | None = None,
        options: dict[str, Any] | None = None,
    ) -> BinaryNode: ...
    def register_incoming_handler(self, registration: object) -> Callable[[], None]: ...
    def unregister_incoming_handler(self, registration: object) -> bool: ...
    def register_incoming_stanza_filter(self, filter: object) -> Callable[[], None]: ...


def create_low_level_coordinator(
    *,
    logger: Logger,
    node_orchestrator: WaNodeOrchestratorLike,
    incoming_node: WaIncomingNodeCoordinatorLike,
    receipt_queue: WaReceiptQueue,
    is_connected: Callable[[], bool],
    default_iq_timeout_ms: float = IQ_TIMEOUT_MS,
) -> WaLowLevelCoordinator:
    """Build a low-level coordinator from its transport dependencies."""

    class _Coordinator:
        async def send_node(self, node: BinaryNode) -> None:
            try:
                await node_orchestrator.send_node(node)
            except Exception as error:
                normalized = to_error(error)
                if receipt_queue.should_queue(node, normalized):
                    receipt_queue.enqueue(node)
                    logger.warn(
                        "queued dangling receipt after send failure",
                        {
                            "id": node.attrs.get("id"),
                            "to": node.attrs.get("to"),
                            "message": normalized.args[0] if normalized.args else "",
                            "queueSize": receipt_queue.size(),
                        },
                    )
                    return
                raise normalized from error

        async def query(
            self,
            node: BinaryNode,
            timeout_ms: float | None = None,
            options: dict[str, Any] | None = None,
        ) -> BinaryNode:
            if not is_connected():
                raise ValueError("client is not connected")
            effective_timeout = (
                default_iq_timeout_ms if timeout_ms is None else timeout_ms
            )
            logger.debug(
                "wa client query",
                {
                    "tag": node.tag,
                    "id": node.attrs.get("id"),
                    "timeoutMs": effective_timeout,
                },
            )
            use_system_id = bool((options or {}).get("useSystemId", False))
            return await node_orchestrator.query(node, effective_timeout, use_system_id)

        def register_incoming_handler(self, registration: object) -> Callable[[], None]:
            return incoming_node.register_incoming_handler(registration)

        def unregister_incoming_handler(self, registration: object) -> bool:
            return incoming_node.unregister_incoming_handler(registration)

        def register_incoming_stanza_filter(self, filter: object) -> Callable[[], None]:
            return incoming_node.register_incoming_stanza_filter(filter)

    return _Coordinator()


__all__ = ["WaLowLevelCoordinator", "create_low_level_coordinator"]
