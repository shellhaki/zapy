"""WebSocket adapter tests (no network; fakes only)."""

from __future__ import annotations

from typing import Any

from zapy._transport.web_socket import _WebsocketsAdapter


class _FailingConnection:
    """Yields one recv failure, then reports an abnormal close."""

    def __init__(self, error: Exception) -> None:
        """Remember the failure to raise from iteration."""
        self._error = error
        self.close_code = 1006
        self.close_reason = "abnormal"

    def __aiter__(self) -> _FailingConnection:
        """Iterate this connection."""
        return self

    async def __anext__(self) -> Any:
        """Always fail, like a dropped socket."""
        raise self._error


async def test_recv_loop_forwards_errors_to_onerror() -> None:
    """A recv failure reaches ``onerror`` (regression: arg mismatch).

    The adapter used to call ``onerror()`` with no arguments while the
    bound handler required the event, so every socket error crashed a
    second time and hid the original failure.
    """
    failure = ConnectionError("recv failed")
    seen_errors: list[Any] = []
    seen_closes: list[Any] = []
    adapter = _WebsocketsAdapter(_FailingConnection(failure))
    adapter.onerror = seen_errors.append
    adapter.onclose = seen_closes.append
    await adapter._recv_loop()
    assert seen_errors == [failure]
    assert seen_closes == [{"code": 1006, "reason": "abnormal", "was_clean": False}]
