"""Binary stanza bridge with event hooks (mirrors ``WaNodeTransport``).

Encodes outbound nodes into framed stanzas, decodes inbound frames, and
re-emits ``node_in``/``node_out``/``frame_in``/``frame_out``/``decode_error``
for debug observers. Stream-end frames are silently dropped; decode errors
are logged and emitted, never thrown.
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from typing import Any

from zapy._infra.log import Logger, get_logger
from zapy._transport.binary import decode_binary_node_stanza, encode_binary_node_stanza
from zapy._transport.node.xml import format_binary_node_as_xml
from zapy._transport.types import BinaryNode
from zapy._util.primitives import to_error

SendFrame = Callable[[bytes], Awaitable[None] | None]
OnNode = Callable[[BinaryNode], Any]


class WaNodeTransport:
    """Sends nodes through bound comms and dispatches inbound frames."""

    def __init__(self, logger: Logger | None = None) -> None:
        self._logger = logger if logger is not None else get_logger(
            "zapy._transport.node"
        )
        self._comms: Any = None
        self._listeners: dict[str, list[Callable[..., None]]] = {}

    def on(self, event: str, callback: Callable[..., None]) -> None:
        """Subscribe to node/frame/decode events (see class docstring)."""
        self._listeners.setdefault(event, []).append(callback)

    def bind_comms(self, comms: Any | None) -> None:
        """Attach (or detach with ``None``) the comms used to write frames."""
        self._comms = comms
        self._logger.debug(
            "node transport bindComms", {"connected": comms is not None}
        )

    async def send_node(self, node: BinaryNode) -> None:
        """Encode ``node`` and write the stanza frame through bound comms."""
        if self._comms is None:
            raise ValueError("comms is not connected")
        self._logger.trace(
            "node transport send node",
            {
                "tag": node.tag,
                "id": node.attrs.get("id"),
                "type": node.attrs.get("type"),
                "xml": format_binary_node_as_xml(node)
                if self._should_include_trace_xml()
                else None,
            },
        )
        frame = encode_binary_node_stanza(node)
        self._emit("node_out", node, frame)
        self._emit("frame_out", frame)
        result = self._comms.send_frame(frame)
        if inspect.isawaitable(result):
            await result

    async def dispatch_incoming_frame(
        self, frame: bytes | bytearray, on_node: OnNode
    ) -> None:
        """Decode ``frame`` and forward the node to ``on_node``."""
        self._emit("frame_in", bytes(frame))
        try:
            node = decode_binary_node_stanza(bytes(frame))
        except Exception as error:
            normalized = to_error(error)
            if str(normalized) == "stream end stanza is not a binary node":
                return
            self._logger.warn(
                "failed to decode binary node frame", {"message": str(normalized)}
            )
            self._emit("decode_error", normalized, bytes(frame))
            return
        self._emit("node_in", node, bytes(frame))
        self._logger.trace(
            "node transport node in",
            {
                "tag": node.tag,
                "id": node.attrs.get("id"),
                "type": node.attrs.get("type"),
                "xml": format_binary_node_as_xml(node)
                if self._should_include_trace_xml()
                else None,
            },
        )
        result = on_node(node)
        if inspect.isawaitable(result):
            await result

    def _should_include_trace_xml(self) -> bool:
        return self._logger.level == "trace"

    def _emit(self, event: str, *args: Any) -> None:
        for callback in self._listeners.get(event, []):
            callback(*args)
