"""Client messaging coordinators (mirrors ``src/client/messaging/``).

Shared foundation for the coordinator modules in this package: message-protocol
constants, JID helpers, an async :class:`PromiseDedup` and the
:class:`ServerClock` protocol.

TEMPORARY (sibling layers not yet ported): every ``WA_*`` constant below is a
verbatim copy of ``src/protocol/message.ts`` / ``src/protocol/defaults.ts``
(the message rows), the JID helpers are verbatim ports of the used parts of
``src/protocol/jid.ts``, :class:`PromiseDedup` mirrors
``src/infra/perf/PromiseDedup.ts`` and :class:`ServerClock` /
:func:`create_server_clock` mirror ``src/util/clock.ts``. They move to their
canonical modules (``zapy._protocol.*``, ``zapy._infra.*``, ``zapy._util.*``)
once those land; the call sites already match the canonical shapes.
"""

from __future__ import annotations

import asyncio
import math
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar, cast

# Verbatim ``src/protocol/defaults.ts`` server names used by the JID helpers.
HOST_DOMAIN: str = "s.whatsapp.net"
GROUP_SERVER: str = "g.us"
BROADCAST_SERVER: str = "broadcast"
LID_SERVER: str = "lid"
HOSTED_SERVER: str = "hosted"
HOSTED_LID_SERVER: str = "hosted.lid"

# Verbatim ``src/protocol/message.ts``.
WA_MESSAGE_TAGS: dict[str, str] = {
    "MESSAGE": "message",
    "ENC": "enc",
    "RECEIPT": "receipt",
    "ACK": "ack",
    "ERROR": "error",
}

# Verbatim ``src/protocol/message.ts``.
WA_ENC_CIPHERTEXT_TYPES: dict[str, str] = {
    "MESSAGE": "msg",
    "PREKEY": "pkmsg",
    "SENDER_KEY": "skmsg",
    "MESSAGE_SECRET": "msmsg",
}

# Verbatim ``src/protocol/message.ts``.
WA_ADDRESSING_MODES: dict[str, str] = {
    "PN": "pn",
    "LID": "lid",
}

# Verbatim ``src/protocol/message.ts``.
WA_MESSAGE_TYPES: dict[str, str] = {
    "ENC_VERSION": "2",
    "MEDIA_NOTIFY": "medianotify",
    "ACK_TYPE_ERROR": "error",
    "ACK_CLASS_ERROR": "error",
    "ACK_CLASS_MESSAGE": "message",
    "ACK_CLASS_CALL": "call",
    "RECEIPT_TYPE_DELIVERY": "delivery",
    "RECEIPT_TYPE_SENDER": "sender",
    "RECEIPT_TYPE_INACTIVE": "inactive",
    "RECEIPT_TYPE_READ": "read",
    "RECEIPT_TYPE_READ_SELF": "read-self",
    "RECEIPT_TYPE_PLAYED": "played",
    "RECEIPT_TYPE_PLAYED_SELF": "played-self",
    "RECEIPT_TYPE_HISTORY_SYNC": "hist_sync",
    "RECEIPT_TYPE_PEER": "peer_msg",
    "RECEIPT_TYPE_SERVER_ERROR": "server-error",
    "RECEIPT_TYPE_RETRY": "retry",
    "RECEIPT_TYPE_ENC_REKEY_RETRY": "enc_rekey_retry",
    "RECEIPT_TYPE_VIEW": "view",
}

# Verbatim ``src/protocol/message.ts``.
WA_RETRYABLE_ACK_CODES: tuple[str, ...] = ("408", "429", "500", "503")

# Verbatim ``src/message/WaMessageClient.ts`` (the TS regex carries the `i` flag).
WA_RETRYABLE_PUBLISH_ERROR_RE: re.Pattern[str] = re.compile(
    r"timeout|socket|connection|closed", re.IGNORECASE
)

# Verbatim ``src/protocol/defaults.ts`` message rows.
MESSAGE_ACK_TIMEOUT_MS: int = 10_000
MESSAGE_MAX_ATTEMPTS: int = 3
MESSAGE_RETRY_DELAY_MS: int = 750


def _find_at_index(jid: str) -> int:
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    return at_index


def split_jid(jid: str) -> tuple[str, str]:
    """Split a JID into ``(user, server)``; throws on invalid shape."""
    at_index = _find_at_index(jid)
    return jid[:at_index], jid[at_index + 1 :]


def _parse_device(jid: str, colon_index: int, at_index: int) -> int:
    if colon_index >= at_index - 1:
        raise ValueError(f"invalid jid device: {jid}")
    device = 0
    for pos in range(colon_index + 1, at_index):
        digit = ord(jid[pos]) - 48
        if digit < 0 or digit > 9:
            raise ValueError(f"invalid jid device: {jid}")
        device = device * 10 + digit
        if device > 2**53 - 1:
            raise ValueError(f"invalid jid device: {jid}")
    return device


def parse_signal_address(jid: str) -> tuple[str, str, int]:
    """Parse a JID into ``(user, server, device)``; device is ``0`` when absent."""
    at_index = _find_at_index(jid)
    colon_index = jid.find(":")
    server = jid[at_index + 1 :]
    if colon_index == -1 or colon_index > at_index:
        return jid[:at_index], server, 0
    return (
        jid[:colon_index],
        server,
        _parse_device(jid, colon_index, at_index),
    )


@dataclass(frozen=True, slots=True)
class ParsedJid:
    """Signal-style parse of a JID plus its user-only and normalized forms."""

    user: str
    server: str
    device: int
    user_jid: str
    normalized_jid: str


def parse_jid_full(jid: str) -> ParsedJid:
    """Parse a JID into its address, user-only and normalized device forms."""
    user, server, device = parse_signal_address(jid)
    user_jid = f"{user}@{server}"
    normalized_jid = user_jid if device == 0 else f"{user}:{device}@{server}"
    return ParsedJid(
        user=user,
        server=server,
        device=device,
        user_jid=user_jid,
        normalized_jid=normalized_jid,
    )


def canonicalize_signal_server(server: str, host_domain: str = HOST_DOMAIN) -> str:
    """Rewrite hosted-account servers back to their canonical Signal server."""
    if server == HOSTED_SERVER:
        return host_domain
    if server == HOSTED_LID_SERVER:
        return LID_SERVER
    return server


def _is_hosted_server_at(jid: str, from_index: int) -> bool:
    length = len(jid) - from_index
    if length == len(HOSTED_SERVER):
        return jid.startswith(HOSTED_SERVER, from_index)
    if length == len(HOSTED_LID_SERVER):
        return jid.startswith(HOSTED_LID_SERVER, from_index)
    return False


def to_user_jid(
    jid: str,
    *,
    canonicalize: bool = False,
    host_domain: str = HOST_DOMAIN,
) -> str:
    """Strip the ``:device`` segment, returning the bare ``user@server`` form."""
    at_index = jid.find("@")
    if 1 <= at_index < len(jid) - 1:
        colon_index = jid.find(":")
        if (colon_index == -1 or colon_index > at_index) and (
            not canonicalize or not _is_hosted_server_at(jid, at_index + 1)
        ):
            return jid
    user, base_server, _ = parse_signal_address(jid)
    server = (
        canonicalize_signal_server(base_server, host_domain)
        if canonicalize
        else base_server
    )
    if server == base_server and len(jid) == len(user) + 1 + len(server):
        return jid
    return f"{user}@{server}"


def normalize_device_jid(jid: str) -> str:
    """Return the JID in full device form (``user@server``, device kept)."""
    user, server, device = parse_signal_address(jid)
    if device == 0:
        return f"{user}@{server}"
    return f"{user}:{device}@{server}"


def _is_jid_type(jid: str, server: str) -> bool:
    at_index = len(jid) - len(server) - 1
    if at_index < 1 or not jid.endswith(server):
        return False
    if ord(jid[at_index]) != 64:
        return False
    for pos in range(at_index):
        if ord(jid[pos]) == 64:
            return False
    return True


def is_group_jid(jid: str) -> bool:
    """Return ``True`` for JIDs on the ``@g.us`` server."""
    return _is_jid_type(jid, GROUP_SERVER)


def is_broadcast_jid(jid: str) -> bool:
    """Return ``True`` for JIDs on the ``@broadcast`` server."""
    return _is_jid_type(jid, BROADCAST_SERVER)


def is_group_or_broadcast_jid(jid: str) -> bool:
    """Return ``True`` for group or broadcast JIDs."""
    return is_group_jid(jid) or is_broadcast_jid(jid)


def is_own_account_jid(jid: str, me_jid: str | None, me_lid: str | None) -> bool:
    """Return ``True`` when ``jid`` is the account's own user (PN or LID)."""
    candidate = to_user_jid(jid, canonicalize=True)
    if me_jid and to_user_jid(me_jid, canonicalize=True) == candidate:
        return True
    return bool(me_lid and to_user_jid(me_lid, canonicalize=True) == candidate)


T = TypeVar("T")


class PromiseDedup:
    """Share one in-flight coroutine across callers keyed by the same string."""

    def __init__(self) -> None:
        self._in_flight: dict[str, asyncio.Task[Any]] = {}

    async def run(self, key: str, task: Callable[[], Awaitable[T]]) -> T:
        """Run ``task`` once per ``key``; concurrent callers share the result."""
        existing = self._in_flight.get(key)
        if existing is not None:
            return cast(T, await existing)

        async def _invoke() -> T:
            return await task()

        created: asyncio.Task[T] = asyncio.ensure_future(_invoke())
        self._in_flight[key] = created
        try:
            return await created
        finally:
            if self._in_flight.get(key) is created:
                del self._in_flight[key]


class ServerClock(Protocol):
    """WhatsApp server clock: local time corrected by the connection skew."""

    def now_ms(self) -> int: ...
    def now_seconds(self) -> int: ...


def create_server_clock(
    get_clock_skew_ms: Callable[[], float | None],
) -> ServerClock:
    """Build a :class:`ServerClock` over a skew getter (``None`` disables)."""

    class _Clock:
        def now_ms(self) -> int:
            skew_ms = get_clock_skew_ms()
            now_ms = int(time.time() * 1000)
            if skew_ms is None or not math.isfinite(skew_ms):
                return now_ms
            return now_ms + int(skew_ms)

        def now_seconds(self) -> int:
            skew_ms = get_clock_skew_ms()
            now_ms = int(time.time() * 1000)
            if skew_ms is None or not math.isfinite(skew_ms):
                corrected_ms = now_ms
            else:
                corrected_ms = now_ms + int(skew_ms)
            return corrected_ms // 1_000

    return _Clock()


__all__ = [
    "BROADCAST_SERVER",
    "GROUP_SERVER",
    "HOST_DOMAIN",
    "HOSTED_LID_SERVER",
    "HOSTED_SERVER",
    "LID_SERVER",
    "MESSAGE_ACK_TIMEOUT_MS",
    "MESSAGE_MAX_ATTEMPTS",
    "MESSAGE_RETRY_DELAY_MS",
    "ParsedJid",
    "PromiseDedup",
    "ServerClock",
    "WA_ADDRESSING_MODES",
    "WA_ENC_CIPHERTEXT_TYPES",
    "WA_MESSAGE_TAGS",
    "WA_MESSAGE_TYPES",
    "WA_RETRYABLE_ACK_CODES",
    "WA_RETRYABLE_PUBLISH_ERROR_RE",
    "canonicalize_signal_server",
    "create_server_clock",
    "is_broadcast_jid",
    "is_group_jid",
    "is_group_or_broadcast_jid",
    "is_own_account_jid",
    "normalize_device_jid",
    "parse_jid_full",
    "parse_signal_address",
    "split_jid",
    "to_user_jid",
]
