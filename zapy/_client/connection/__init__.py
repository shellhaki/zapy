"""Connection management: lifecycle plus dangling receipt buffering."""

from zapy._client.connection.manager import WaConnectionManager
from zapy._client.connection.receipt_queue import WaReceiptQueue

__all__ = ["WaConnectionManager", "WaReceiptQueue"]
