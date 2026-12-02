"""Dangling receipt queue (mirrors ``WaReceiptQueue``).

Receipts that fail to send because the socket dropped are buffered here and
replayed after reconnect instead of thrown.
"""

from __future__ import annotations

from zapy._transport.types import BinaryNode

# Verbatim ``src/protocol/defaults.ts`` (lands with the protocol layer).
_MAX_DANGLING_RECEIPTS: int = 2_048

# Verbatim ``src/protocol/message.ts`` (receipt tag).
_RECEIPT_TAG: str = "receipt"

# Verbatim error shapes the oracle treats as a dropped socket.
_SOCKET_CLOSED_PREFIX: str = "socket closed ("


def _is_socket_closed_error(message: str) -> bool:
    normalized = message.strip().lower()
    return (
        normalized == "comms is not connected"
        or normalized == "websocket is not connected"
        or normalized == "noise session socket closed"
        or normalized.startswith(_SOCKET_CLOSED_PREFIX)
    )


class WaReceiptQueue:
    """Bounded ring of receipts that failed to send on a dead socket."""

    def __init__(self, *, max_size: int = _MAX_DANGLING_RECEIPTS) -> None:
        self._max_size = max_size
        self._nodes: list[BinaryNode] = []
        self._head = 0

    def should_queue(self, node: BinaryNode, error: BaseException) -> bool:
        """Whether a failed ``node`` send with ``error`` should be buffered."""
        if node.tag != _RECEIPT_TAG:
            return False
        message = str(error.args[0]) if error.args else str(error)
        return _is_socket_closed_error(message)

    def enqueue(self, node: BinaryNode) -> None:
        """Buffer one receipt, dropping the oldest past the max size."""
        if self._max_size <= 0:
            return
        if self.size() >= self._max_size:
            self._head += 1
        if self._head > 64 and self._head * 2 >= len(self._nodes):
            live = self._nodes[self._head :]
            self._nodes = live
            self._head = 0
        self._nodes.append(node)

    def take(self) -> list[BinaryNode]:
        """Drain the queue in insertion order."""
        if self._head >= len(self._nodes):
            self._nodes = []
            self._head = 0
            return []
        out = self._nodes[self._head :]
        self._nodes = []
        self._head = 0
        return out

    def size(self) -> int:
        """Number of buffered receipts."""
        return len(self._nodes) - self._head


__all__ = ["WaReceiptQueue"]
