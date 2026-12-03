"""Public error hierarchy for ``zapy``.

Every error carries a stable :attr:`code` so AI-agent flows can branch on
failure kinds without parsing message text.

Example:
    ```python
    from zapy import errors

    try:
        await client.send_text("2348012345678", "hello")
    except errors.SendError as exc:
        print(exc.code)  # "send_error"
    ```
"""

from __future__ import annotations

__all__ = [
    "ZapyError",
    "ConnectionError",
    "AuthError",
    "SendError",
    "TimeoutError",
    "NotLoggedIn",
]


class ZapyError(Exception):
    """Base class for every error raised by the ``zapy`` public API.

    Example:
        ```python
        from zapy import errors

        try:
            await client.start()
        except errors.ZapyError as exc:
            print(exc.code)
        ```
    """

    code: str = "zapy_error"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        """Store ``message`` and an optional per-instance ``code`` override."""
        super().__init__(message)
        if code is not None:
            self.code = code


class ConnectionError(ZapyError):  # noqa: F811 - intentional public name
    """The client is not connected, or the connection dropped.

    Check the network, then call ``await client.start()`` (or use
    ``client.run()`` so reconnects happen automatically).

    Example:
        ```python
        from zapy import errors

        try:
            await client.send_text("2348012345678", "hi")
        except errors.ConnectionError:
            await client.start()
        ```
    """

    code: str = "connection_error"


class AuthError(ZapyError):
    """Pairing or login failed (bad QR scan, expired code, rejected device).

    Delete the session store (``./.zapy/<session>.sqlite`` by default) and
    pair again to recover.

    Example:
        ```python
        from zapy import errors

        try:
            await client.start()
        except errors.AuthError:
            print("scan the QR code again")
        ```
    """

    code: str = "auth_error"


class SendError(ZapyError):
    """A message could not be delivered (server NACK, timeout, bad target).

    Verify the recipient JID/phone number and retry; the original error is
    available as ``__cause__``.

    Example:
        ```python
        from zapy import errors

        try:
            await client.send_text(chat, "hi")
        except errors.SendError as exc:
            print("send failed:", exc)
        ```
    """

    code: str = "send_error"


class TimeoutError(ZapyError):  # noqa: F811 - intentional public name
    """An operation (often :meth:`Client.wait_for`) timed out.

    Retry the wait, possibly with a longer ``timeout``.

    Example:
        ```python
        from zapy import errors

        try:
            await client.wait_for("message", timeout=30.0)
        except errors.TimeoutError:
            print("nobody replied in time")
        ```
    """

    code: str = "timeout"


class NotLoggedIn(ZapyError):
    """The client has no paired session (never paired, or logged out).

    Pair first: ``await client.start()`` prints a QR code on a fresh
    session; scan it with the phone to log in.

    Example:
        ```python
        from zapy import errors

        try:
            await client.send_text(chat, "hi")
        except errors.NotLoggedIn:
            print("pair the device first")
        ```
    """

    code: str = "not_logged_in"
