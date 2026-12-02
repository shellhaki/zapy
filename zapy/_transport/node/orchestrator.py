"""IQ request/response matching with per-query timeouts."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from zapy._infra.log import Logger
from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._transport.node.helpers import (
    NodeIdGenerator,
    create_mobile_node_id_generator,
    create_node_id_generator,
)
from zapy._transport.types import BinaryNode
from zapy._util.primitives import to_error


@dataclass
class _PendingQuery:
    future: asyncio.Future[BinaryNode]
    timer: asyncio.TimerHandle


class WaNodeOrchestrator:
    """Matches inbound IQ responses to outbound queries by stanza id."""

    def __init__(
        self,
        *,
        logger: Logger,
        send_node: Callable[[BinaryNode], Awaitable[None]],
        default_timeout_ms: float = _defaults.NODE_QUERY_TIMEOUT_MS,
        host_domain: str = _defaults.HOST_DOMAIN,
        mobile_iq_id_format: Callable[[], bool] | None = None,
    ) -> None:
        self._logger = logger
        self._send_node = send_node
        self._default_timeout_ms = default_timeout_ms
        self._host_domain = host_domain
        self._mobile_iq_id_format = mobile_iq_id_format or (lambda: False)
        self._id_generator: NodeIdGenerator | None = None
        self._id_generator_task: asyncio.Task[NodeIdGenerator] | None = None
        self._pending_queries: dict[str, _PendingQuery] = {}

    def has_pending(self) -> bool:
        """Whether any query is awaiting a response."""
        return bool(self._pending_queries)

    def clear_pending(self, reason: Exception) -> None:
        """Reject every pending query with ``reason``."""
        if not self._pending_queries:
            return
        self._logger.debug(
            "clearing pending node queries",
            {"count": len(self._pending_queries), "reason": str(reason)},
        )
        pending = list(self._pending_queries.values())
        self._pending_queries.clear()
        for item in pending:
            item.timer.cancel()
            if not item.future.done():
                item.future.set_exception(reason)

    def try_resolve_pending(self, node: BinaryNode) -> bool:
        """Resolve the query waiting for ``node.id``. Returns whether one matched."""
        node_id = node.attrs.get("id")
        if not node_id:
            return False
        pending = self._pending_queries.get(node_id)
        if pending is None:
            return False
        pending.timer.cancel()
        del self._pending_queries[node_id]
        self._logger.trace(
            "resolved pending query node",
            {"id": node_id, "tag": node.tag, "type": node.attrs.get("type")},
        )
        if not pending.future.done():
            pending.future.set_result(node)
        return True

    async def handle_incoming_node(self, node: BinaryNode) -> bool:
        """Route an inbound node: resolve a pending query or auto-answer pings."""
        if self.try_resolve_pending(node):
            return True
        is_iq = node.tag == WA_NODE_TAGS["IQ"]
        is_get = node.attrs.get("type") == WA_IQ_TYPES["GET"]
        if not is_iq or not is_get:
            return False
        if node.attrs.get("xmlns") not in (
            WA_XMLNS["XMPP_PING"],
            WA_XMLNS["WHATSAPP_PING"],
        ):
            return False
        attrs: dict[str, str] = {
            "to": node.attrs.get("from", self._host_domain),
            "type": WA_IQ_TYPES["RESULT"],
        }
        if node.attrs.get("id"):
            attrs["id"] = node.attrs["id"]
        await self._send_node(BinaryNode(tag=WA_NODE_TAGS["IQ"], attrs=attrs))
        self._logger.debug(
            "auto-responded to ping iq",
            {"id": node.attrs.get("id"), "xmlns": node.attrs.get("xmlns")},
        )
        return True

    async def send_node(self, node: BinaryNode, auto_id: bool = True) -> None:
        """Send a node, generating a stanza id unless told otherwise."""
        await self._send_node(await self._with_auto_id(node) if auto_id else node)

    async def query(
        self,
        node: BinaryNode,
        timeout_ms: float | None = None,
        use_system_id: bool = False,
    ) -> BinaryNode:
        """Send an IQ and wait for the response with a matching id."""
        wait_ms = self._default_timeout_ms if timeout_ms is None else timeout_ms
        outbound = await self._with_auto_id(node, use_system_id)
        node_id = outbound.attrs.get("id")
        if not node_id:
            raise ValueError("query node id is required")
        if node_id in self._pending_queries:
            raise ValueError(f"pending node id collision: {node_id}")
        query_logger = self._logger.child({"id": node_id})
        query_logger.debug(
            "sending query node",
            {
            "tag": outbound.tag,
            "type": outbound.attrs.get("type"),
            "timeoutMs": wait_ms,
        },
        )
        loop = asyncio.get_running_loop()
        future: asyncio.Future[BinaryNode] = loop.create_future()

        def on_timeout() -> None:
            self._pending_queries.pop(node_id, None)
            query_logger.warn("query node timeout", {"timeoutMs": wait_ms})
            if not future.done():
                future.set_exception(
                    TimeoutError(f"query timeout ({node_id}) after {wait_ms}ms")
                )

        timer = loop.call_later(wait_ms / 1000, on_timeout)
        self._pending_queries[node_id] = _PendingQuery(future=future, timer=timer)

        async def _send() -> None:
            try:
                await self._send_node(outbound)
            except Exception as error:
                timer.cancel()
                self._pending_queries.pop(node_id, None)
                normalized = to_error(error)
                query_logger.warn(
                    "failed to send query node", {"message": str(normalized)}
                )
                if not future.done():
                    future.set_exception(normalized)

        asyncio.ensure_future(_send())
        return await future

    async def _with_auto_id(
        self, node: BinaryNode, use_system_id: bool = False
    ) -> BinaryNode:
        if node.attrs.get("id"):
            return node
        generator = await self._get_id_generator()
        if use_system_id and generator.next_system is not None:
            generated_id = generator.next_system()
        else:
            generated_id = generator.next()
        self._logger.trace(
            "generated stanza id", {"id": generated_id, "system": use_system_id}
        )
        return BinaryNode(
            tag=node.tag, attrs={**node.attrs, "id": generated_id}, content=node.content
        )

    async def _get_id_generator(self) -> NodeIdGenerator:
        if self._id_generator is not None:
            return self._id_generator
        if self._mobile_iq_id_format():
            self._id_generator = create_mobile_node_id_generator()
            self._logger.debug(
                "generated stanza prefix (mobile)",
            {"prefix": self._id_generator.prefix},
            )
            return self._id_generator
        if self._id_generator_task is None:
            self._id_generator_task = asyncio.ensure_future(_make_web_generator())
        try:
            generator = await self._id_generator_task
        except Exception as error:
            self._id_generator_task = None
            raise to_error(error) from error
        if self._id_generator is None:
            self._id_generator = generator
            self._logger.debug(
                "generated stanza prefix", {"prefix": generator.prefix}
            )
        return generator

async def _make_web_generator() -> NodeIdGenerator:
    return create_node_id_generator()
