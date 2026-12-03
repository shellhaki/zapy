"""Plain-``str`` JID helpers for the public API.

JIDs stay plain strings everywhere (same as the TS source); this module
wraps :mod:`zapy._protocol.jid` with the small friendly surface used by
:mod:`zapy.client` (phone-number normalization included).

Example:
    ```python
    from zapy import jid

    jid.normalize("2348012345678")  # "2348012345678@s.whatsapp.net"
    jid.is_group("123-456@g.us")  # True
    ```
"""

from __future__ import annotations

from zapy._protocol import jid as _jid

__all__ = [
    "parse",
    "normalize",
    "is_group",
    "is_user",
    "is_lid",
    "is_newsletter",
    "is_broadcast",
    "to_user_jid",
]


def parse(jid_str: str) -> tuple[str, str]:
    """Split ``jid_str`` into a ``(user, server)`` pair.

    Example:
        ```python
        from zapy import jid

        jid.parse("2348012345678@s.whatsapp.net")
        # ("2348012345678", "s.whatsapp.net")
        ```
    """
    return _jid.split_jid(jid_str)


def normalize(recipient: str) -> str:
    """Normalize a user-supplied recipient into a canonical JID.

    Accepts full JIDs (returned unchanged), bare phone numbers (mapped to
    ``@s.whatsapp.net``) and group ids containing ``-`` (mapped to
    ``@g.us``).

    Example:
        ```python
        from zapy import jid

        jid.normalize("2348012345678")  # "2348012345678@s.whatsapp.net"
        jid.normalize("123-456")  # "123-456@g.us"
        ```
    """
    return _jid.normalize_recipient_jid(recipient)


def is_group(jid_str: str) -> bool:
    """Whether ``jid_str`` lives on the ``@g.us`` group server.

    Example:
        ```python
        from zapy import jid

        jid.is_group("123-456@g.us")  # True
        ```
    """
    return _jid.is_group_jid(jid_str)


def is_user(jid_str: str) -> bool:
    """Whether ``jid_str`` lives on the ``@s.whatsapp.net`` user server.

    Example:
        ```python
        from zapy import jid

        jid.is_user("2348012345678@s.whatsapp.net")  # True
        ```
    """
    return _jid.is_user_jid(jid_str)


def is_lid(jid_str: str) -> bool:
    """Whether ``jid_str`` lives on the ``@lid`` server.

    Example:
        ```python
        from zapy import jid

        jid.is_lid("1234@lid")  # True
        ```
    """
    return _jid.is_lid_jid(jid_str)


def is_newsletter(jid_str: str) -> bool:
    """Whether ``jid_str`` lives on the ``@newsletter`` server.

    Example:
        ```python
        from zapy import jid

        jid.is_newsletter("123@newsletter")  # True
        ```
    """
    return _jid.is_newsletter_jid(jid_str)


def is_broadcast(jid_str: str) -> bool:
    """Whether ``jid_str`` lives on the ``@broadcast`` server.

    Example:
        ```python
        from zapy import jid

        jid.is_broadcast("123@broadcast")  # True
        ```
    """
    return _jid.is_broadcast_jid(jid_str)


def to_user_jid(jid_str: str) -> str:
    """Strip the ``:device`` segment, returning the bare ``user@server`` form.

    Example:
        ```python
        from zapy import jid

        jid.to_user_jid("2348012345678:42@s.whatsapp.net")
        # "2348012345678@s.whatsapp.net"
        ```
    """
    return _jid.to_user_jid(jid_str)
