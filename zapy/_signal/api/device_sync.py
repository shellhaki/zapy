"""Device-list and LID-mapping sync over usync (mirrors ``SignalDeviceSyncApi``).

TEMPORARY (sibling layers not yet ported): the ``_``-prefixed JID helpers,
usync IQ builders, SID generator, protocol-error logger and ``_PromiseDedup``
below are verbatim ports of ``src/protocol/jid.ts``,
``src/transport/node/builders/usync.ts``, ``src/transport/node/usync.ts`` and
``src/infra/perf/PromiseDedup.ts``. They move to their canonical modules once
those land; the call sites already match the canonical shapes.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any, Literal, TypeVar, cast

from zapy._infra.log import Logger
from zapy._protocol import defaults as _defaults
from zapy._protocol.jid import parse_phone_jid
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._store.contracts.device_list import WaDeviceListStore
from zapy._store.contracts.device_list import WaDeviceListSnapshot
from zapy._transport.node.helpers import (
    create_node_id_generator,
    find_node_child,
    get_node_children_by_tag,
    get_node_text_content,
)
from zapy._transport.node.query import assert_iq_result
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int, to_error

T = TypeVar("T")

QueryFn = Callable[[BinaryNode, float | None], Awaitable[BinaryNode]]

_LID_SERVER: str = "lid"
_HOSTED_SERVER: str = "hosted"
_HOSTED_LID_SERVER: str = "hosted.lid"
_HOSTED_DEVICE_ID: int = 99
_SIGNAL_FETCH_KEY_BUNDLES_TIMEOUT_MS: float = 20_000

_USYNC_CONTEXT_INTERACTIVE: str = "interactive"
_USYNC_MODE_QUERY: str = "query"
_USYNC_INDEX: str = "0"
_USYNC_LAST: str = "true"


def _now_ms() -> int:
    """Wall-clock milliseconds (mirrors ``Date.now()``)."""
    return int(time.time() * 1000)


def _parse_js_int(text: str) -> int | None:
    """Leading-digit integer like ``Number.parseInt(text, 10)``, else ``None``."""
    stripped = text.lstrip()
    sign = 1
    if stripped.startswith(("+", "-")):
        if stripped.startswith("-"):
            sign = -1
        stripped = stripped[1:]
    digits = ""
    for char in stripped:
        if "0" <= char <= "9":
            digits += char
        else:
            break
    if not digits:
        return None
    value = sign * int(digits, 10)
    return value if abs(value) <= 2**53 - 1 else None


def _is_jid_type(jid: str, server: str) -> bool:
    """Whether ``jid`` has exactly the ``user@server`` shape (single ``@``)."""
    at_index = len(jid) - len(server) - 1
    if at_index < 1 or not jid.endswith(server) or jid[at_index] != "@":
        return False
    return "@" not in jid[:at_index]


def _is_lid_jid(jid: str) -> bool:
    """Whether ``jid`` is in the ``@lid`` server."""
    return _is_jid_type(jid, _LID_SERVER)


def _is_user_jid(jid: str) -> bool:
    """Whether ``jid`` is a phone-number user JID."""
    return _is_jid_type(jid, _defaults.HOST_DOMAIN)


def _find_at_index(jid: str) -> int:
    """Index of ``@``, throwing on malformed JIDs."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    return at_index


def _split_jid(jid: str) -> tuple[str, str]:
    """Split a JID into ``(user, server)`` parts."""
    at_index = _find_at_index(jid)
    return (jid[:at_index], jid[at_index + 1 :])


def _canonicalize_signal_server(server: str, host_domain: str) -> str:
    """Map hosted-account server variants back to their canonical server."""
    if server == _HOSTED_SERVER:
        return host_domain
    if server == _HOSTED_LID_SERVER:
        return _LID_SERVER
    return server


def _to_user_jid(
    jid: str, canonicalize_signal_server: bool = False, host_domain: str | None = None
) -> str:
    """Strip the ``:device`` segment, optionally canonicalizing hosted servers."""
    host = host_domain if host_domain is not None else _defaults.HOST_DOMAIN
    at_index = jid.find("@")
    if at_index >= 1 and at_index < len(jid) - 1:
        colon_index = jid.find(":")
        server = jid[at_index + 1 :]
        hosted = server == _HOSTED_SERVER or server == _HOSTED_LID_SERVER
        if (colon_index == -1 or colon_index > at_index) and not (
            canonicalize_signal_server and hosted
        ):
            return jid
    address = _parse_signal_address_parts(jid)
    base_server = address[1]
    server = (
        _canonicalize_signal_server(base_server, host)
        if canonicalize_signal_server
        else base_server
    )
    return f"{address[0]}@{server}"


def _parse_signal_address_parts(jid: str) -> tuple[str, str, int]:
    """Parse a JID into ``(user, server, device)``; ``device`` is ``0`` when absent."""
    at_index = _find_at_index(jid)
    colon_index = jid.find(":")
    server = jid[at_index + 1 :]
    if colon_index == -1 or colon_index > at_index:
        return (jid[:at_index], server, 0)
    if colon_index >= at_index - 1:
        raise ValueError(f"invalid jid device: {jid}")
    device = 0
    for char in jid[colon_index + 1 : at_index]:
        if char < "0" or char > "9":
            raise ValueError(f"invalid jid device: {jid}")
        device = device * 10 + (ord(char) - 48)
        if device > 2**53 - 1:
            raise ValueError(f"invalid jid device: {jid}")
    return (jid[:colon_index], server, device)


def _is_hosted_device_id(device_id: int) -> bool:
    """Whether ``device_id`` is the WhatsApp hosted-device id."""
    return device_id == _HOSTED_DEVICE_ID


def _build_device_jid(
    user: str,
    normalized_server: str,
    device_id: int,
    raw_server: str | None = None,
    is_hosted: bool = False,
) -> str:
    """Build a device JID from its parts, preserving the hosted variant."""
    if is_hosted:
        if not _is_hosted_device_id(device_id):
            return f"{user}:{device_id}@{normalized_server}"
        hosted_server = (
            _HOSTED_LID_SERVER
            if raw_server == _HOSTED_LID_SERVER or normalized_server == _LID_SERVER
            else _HOSTED_SERVER
        )
        return f"{user}:{_HOSTED_DEVICE_ID}@{hosted_server}"
    if device_id == 0:
        return f"{user}@{normalized_server}"
    return f"{user}:{device_id}@{normalized_server}"


@dataclass(frozen=True, slots=True)
class _WaUsyncProtocolError:
    """Per-protocol ``code / text / backoff`` envelope of a usync result."""

    code: int | None
    text: str | None
    backoff_seconds: int | None


@dataclass(frozen=True, slots=True)
class _WaUsyncResultEnvelope:
    """Per-protocol errors plus ``refresh`` hints of a usync IQ result."""

    errors: dict[str, _WaUsyncProtocolError]
    refresh: dict[str, int]


def _parse_usync_result_envelope(result: BinaryNode) -> _WaUsyncResultEnvelope:
    """Extract per-protocol error envelopes and ``refresh`` hints."""
    usync_node = find_node_child(result, WA_NODE_TAGS["USYNC"])
    if usync_node is None:
        return _WaUsyncResultEnvelope(errors={}, refresh={})
    result_node = find_node_child(usync_node, "result")
    if result_node is None or not isinstance(result_node.content, list):
        return _WaUsyncResultEnvelope(errors={}, refresh={})
    errors: dict[str, _WaUsyncProtocolError] = {}
    refresh: dict[str, int] = {}
    for proto_node in result_node.content:
        error_node = find_node_child(proto_node, WA_NODE_TAGS["ERROR"])
        if error_node is not None:
            errors[proto_node.tag] = _WaUsyncProtocolError(
                code=parse_optional_int(error_node.attrs.get("code")),
                text=error_node.attrs.get("text"),
                backoff_seconds=parse_optional_int(error_node.attrs.get("backoff")),
            )
            continue
        refresh_seconds = parse_optional_int(proto_node.attrs.get("refresh"))
        if refresh_seconds is not None:
            refresh[proto_node.tag] = refresh_seconds
    return _WaUsyncResultEnvelope(errors=errors, refresh=refresh)


def _iterate_usync_users(result: BinaryNode) -> list[BinaryNode] | None:
    """User nodes of a usync IQ result, or ``None`` without a usync envelope."""
    usync_node = find_node_child(result, WA_NODE_TAGS["USYNC"])
    if usync_node is None:
        return None
    list_node = find_node_child(usync_node, WA_NODE_TAGS["LIST"])
    if list_node is None:
        return None
    return get_node_children_by_tag(list_node, WA_NODE_TAGS["USER"])


def _build_usync_iq(
    sid: str,
    query_protocol_nodes: list[BinaryNode],
    users: list[BinaryNode],
    host_domain: str,
) -> BinaryNode:
    """``<iq type=get xmlns=usync>`` wrapping the query protocols and users."""
    if not query_protocol_nodes:
        raise ValueError("usync query must include at least one protocol node")
    return BinaryNode(
        tag=WA_NODE_TAGS["IQ"],
        attrs={
            "to": host_domain,
            "type": WA_IQ_TYPES["GET"],
            "xmlns": WA_XMLNS["USYNC"],
        },
        content=[
            BinaryNode(
                tag=WA_NODE_TAGS["USYNC"],
                attrs={
                    "sid": sid,
                    "index": _USYNC_INDEX,
                    "last": _USYNC_LAST,
                    "mode": _USYNC_MODE_QUERY,
                    "context": _USYNC_CONTEXT_INTERACTIVE,
                },
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["QUERY"],
                        attrs={},
                        content=query_protocol_nodes,
                    ),
                    BinaryNode(
                        tag=WA_NODE_TAGS["LIST"],
                        attrs={},
                        content=users,
                    ),
                ],
            )
        ],
    )


def _create_usync_sid_generator() -> Callable[[], Awaitable[str]]:
    """SID generator backed by the stanza id generator (mirrors the oracle)."""
    generator = create_node_id_generator()

    async def generate_sid() -> str:
        return generator.next()

    return generate_sid


def _log_usync_protocol_errors(
    envelope: _WaUsyncResultEnvelope, logger: Logger, context: str
) -> None:
    """Warn once per errored usync protocol."""
    for protocol, error in envelope.errors.items():
        logger.warn(
            "usync protocol error",
            {
                "context": context,
                "protocol": protocol,
                "code": error.code,
                "text": error.text,
                "backoffSeconds": error.backoff_seconds,
            },
        )


class _PromiseDedup:
    """Deduplicates concurrent async work by key (mirrors ``PromiseDedup``)."""

    def __init__(self) -> None:
        self._in_flight: dict[str, asyncio.Future[Any]] = {}

    async def run(self, key: str, task: Callable[[], Awaitable[T]]) -> T:
        existing = self._in_flight.get(key)
        if existing is not None:
            return cast(T, await existing)
        future: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._in_flight[key] = future
        try:
            result = await task()
        except Exception as error:
            if not future.done():
                future.set_exception(error)
            raise
        else:
            if not future.done():
                future.set_result(result)
            return result
        finally:
            self._in_flight.pop(key, None)


SignalLidSyncStatus = Literal["in", "out", "invalid", "error", "unanswered"]
"""Outcome of a LID sync lookup for one phone number."""


@dataclass(frozen=True, slots=True)
class SignalLidSyncError:
    """Server error behind an ``error`` or ``unanswered`` LID lookup."""

    code: str | None = None
    text: str | None = None
    backoff_seconds: int | None = None


@dataclass(frozen=True, slots=True)
class SignalLidSyncResult:
    """One LID lookup: the queried/corrected phone JID plus the verdict."""

    queried_jid: str
    phone_jid: str
    lid_jid: str | None
    exists: bool
    invalid: bool
    status: SignalLidSyncStatus
    error: SignalLidSyncError | None = None


@dataclass(frozen=True, slots=True)
class SignalDeviceListEntry:
    """Resolved per-user device JIDs (matches the on-store snapshot)."""

    jid: str
    device_jids: Sequence[str]


@dataclass(frozen=True, slots=True)
class SignalUserJidPair:
    """Both addressing forms of a 1:1 user, as far as they could be resolved."""

    lid_jid: str | None
    pn_jid: str | None


@dataclass(frozen=True, slots=True)
class _ParsedLidSyncEntry:
    """One raw LID row before it is joined back to the queried JID."""

    jid: str
    lid_jid: str | None
    phone_jid: str | None
    status: SignalLidSyncStatus
    error: SignalLidSyncError | None = None


def _error_message(error: Exception | object) -> str:
    """Readable message for a caught failure (mirrors ``toError().message``)."""
    normalized = to_error(error)
    return str(normalized.args[0]) if normalized.args else str(normalized)


def _to_lid_sync_error(error_node: BinaryNode) -> SignalLidSyncError:
    code = error_node.attrs.get("code")
    text = error_node.attrs.get("text")
    return SignalLidSyncError(
        code=code if code is not None else None,
        text=text if text is not None else None,
    )


def _to_lid_sync_protocol_error(
    error: _WaUsyncProtocolError,
) -> SignalLidSyncError:
    return SignalLidSyncError(
        code=str(error.code) if error.code is not None else None,
        text=error.text,
        backoff_seconds=error.backoff_seconds,
    )


class SignalDeviceSyncApi:
    """Resolves device lists and LID mappings via usync.

    Concurrent calls for the same JIDs share one server query.

    Example:
        >>> api = SignalDeviceSyncApi(logger=logger, query=send_iq)
        >>> await api.sync_device_list(["5511999999999@s.whatsapp.net"])
    """

    def __init__(
        self,
        logger: Logger,
        query: QueryFn,
        device_list_store: WaDeviceListStore | None = None,
        default_timeout_ms: float | None = None,
        host_domain: str | None = None,
        generate_sid: Callable[[], Awaitable[str]] | None = None,
    ) -> None:
        self._logger = logger
        self._query = query
        self._device_list_store = device_list_store
        self._default_timeout_ms = (
            _SIGNAL_FETCH_KEY_BUNDLES_TIMEOUT_MS
            if default_timeout_ms is None
            else default_timeout_ms
        )
        self._host_domain = (
            _defaults.HOST_DOMAIN if host_domain is None else host_domain
        )
        self._generate_sid = (
            _create_usync_sid_generator() if generate_sid is None else generate_sid
        )
        self._sync_dedup = _PromiseDedup()

    async def sync_device_list(
        self,
        user_jids: Sequence[str],
        timeout_ms: float | None = None,
    ) -> list[SignalDeviceListEntry]:
        """Refresh the device list for every JID; returns per-user device JIDs."""
        effective_timeout = (
            self._default_timeout_ms if timeout_ms is None else timeout_ms
        )
        normalized_users = self._normalize_users(user_jids)
        if not normalized_users:
            return []
        dedup_key = ",".join(normalized_users)

        async def run() -> list[SignalDeviceListEntry]:
            return await self._sync_device_list_internal(
                normalized_users, effective_timeout
            )

        return await self._sync_dedup.run(dedup_key, run)

    async def _sync_device_list_internal(
        self, normalized_users: list[str], timeout_ms: float
    ) -> list[SignalDeviceListEntry]:
        now_ms = _now_ms()
        cached_by_user: dict[str, Sequence[str]] = {}
        if self._device_list_store is not None:
            users_to_query = await self._collect_users_to_query(
                normalized_users, now_ms, cached_by_user, self._device_list_store
            )
        else:
            users_to_query = list(normalized_users)

        if not users_to_query:
            return [
                SignalDeviceListEntry(jid=jid, device_jids=cached_by_user.get(jid, []))
                for jid in normalized_users
            ]

        sid = await self._generate_sid()
        request = self._make_device_sync_request(users_to_query, sid)
        self._logger.debug(
            "signal device sync request",
            {"users": len(users_to_query), "timeoutMs": timeout_ms},
        )
        response = await self._query(request, timeout_ms)
        parsed = self._parse_device_sync_response(response, users_to_query)
        if self._device_list_store is not None:
            updated_at_ms = _now_ms()
            await self._device_list_store.upsert_user_devices_batch(
                [
                    WaDeviceListSnapshot(
                        user_jid=entry.jid,
                        device_jids=entry.device_jids,
                        updated_at_ms=updated_at_ms,
                    )
                    for entry in parsed
                ]
            )
        parsed_by_user = {entry.jid: entry.device_jids for entry in parsed}
        merged: list[SignalDeviceListEntry] = []
        total_devices = 0
        for jid in normalized_users:
            device_jids = parsed_by_user.get(jid, cached_by_user.get(jid, []))
            total_devices += len(device_jids)
            merged.append(SignalDeviceListEntry(jid=jid, device_jids=device_jids))
        self._logger.debug(
            "signal device sync success",
            {"users": len(merged), "devices": total_devices},
        )
        return merged

    async def query_lids_by_phone_jids(
        self,
        phone_jids: Sequence[str],
        timeout_ms: float | None = None,
    ) -> list[SignalLidSyncResult]:
        """Look up LIDs for phone JIDs; one entry per input with the verdict."""
        effective_timeout = (
            self._default_timeout_ms if timeout_ms is None else timeout_ms
        )
        normalized_phone_jids = self._normalize_users(phone_jids)
        if not normalized_phone_jids:
            return []
        sid = await self._generate_sid()
        request = self._make_lid_sync_request(normalized_phone_jids, sid)
        self._logger.debug(
            "signal lid sync request",
            {"users": len(normalized_phone_jids), "timeoutMs": effective_timeout},
        )
        response = await self._query(request, effective_timeout)
        entries, protocol_error = self._parse_lid_sync_response(
            response, normalized_phone_jids
        )
        entry_by_phone_jid = {entry.jid: entry for entry in entries}
        result: list[SignalLidSyncResult] = []
        found = 0
        for queried_jid in normalized_phone_jids:
            hit = entry_by_phone_jid.get(queried_jid)
            status = hit.status if hit is not None else "unanswered"
            own_error = (
                hit is not None
                and hit.error is not None
                and (hit.error.code is not None or hit.error.text is not None)
            )
            if own_error and hit is not None and hit.error is not None:
                error: SignalLidSyncError | None = hit.error
            elif status == "unanswered" or status == "error":
                error = protocol_error
            else:
                error = None
            phone_jid = queried_jid
            if hit is not None and hit.phone_jid is not None:
                phone_jid = hit.phone_jid
            resolved = SignalLidSyncResult(
                queried_jid=queried_jid,
                phone_jid=phone_jid,
                lid_jid=hit.lid_jid if hit is not None else None,
                exists=status == "in",
                invalid=status == "invalid",
                status=status,
                error=error,
            )
            if resolved.exists:
                found += 1
            result.append(resolved)
        self._logger.debug(
            "signal lid sync success", {"users": len(result), "found": found}
        )
        await self._propagate_alt_user_jids(result)
        return result

    async def resolve_user_jid_pair(
        self,
        user_jid: str,
        timeout_ms: float | None = None,
    ) -> SignalUserJidPair:
        """Resolve both addressing forms for a 1:1 user JID.

        Cache-first via the device-list store with a one-shot usync fallback
        for PN inputs. LID inputs have no reverse lookup; unknown forms
        resolve to ``(None, None)``.
        """
        effective_timeout = (
            self._default_timeout_ms if timeout_ms is None else timeout_ms
        )
        if _is_lid_jid(user_jid):
            return SignalUserJidPair(
                lid_jid=user_jid,
                pn_jid=await self._find_cached_alt_form(user_jid, _is_user_jid),
            )
        if not _is_user_jid(user_jid):
            return SignalUserJidPair(lid_jid=None, pn_jid=None)
        cached_lid = await self._find_cached_alt_form(user_jid, _is_lid_jid)
        if cached_lid is not None:
            return SignalUserJidPair(lid_jid=cached_lid, pn_jid=user_jid)
        try:
            results = await self.query_lids_by_phone_jids([user_jid], effective_timeout)
            match = next(
                (entry for entry in results if entry.queried_jid == user_jid), None
            )
            if match is not None and match.lid_jid is not None:
                return SignalUserJidPair(lid_jid=match.lid_jid, pn_jid=match.phone_jid)
        except Exception as error:
            self._logger.debug(
                "lid usync resolution failed for jid pair",
                {"jid": user_jid, "message": _error_message(error)},
            )
        return SignalUserJidPair(lid_jid=None, pn_jid=user_jid)

    async def _find_cached_alt_form(
        self, user_jid: str, matches: Callable[[str], bool]
    ) -> str | None:
        """Device-list snapshot form of ``user_jid`` satisfying ``matches``."""
        if self._device_list_store is None:
            return None
        try:
            snapshot = await self._device_list_store.find_by_any_user_jid(user_jid)
            if snapshot is not None:
                if matches(snapshot.user_jid):
                    return snapshot.user_jid
                if snapshot.alt_user_jid is not None and matches(snapshot.alt_user_jid):
                    return snapshot.alt_user_jid
        except Exception as error:
            self._logger.debug(
                "device-list lookup failed for jid pair",
                {"jid": user_jid, "message": _error_message(error)},
            )
        return None

    async def _propagate_alt_user_jids(
        self, results: Sequence[SignalLidSyncResult]
    ) -> None:
        """Record resolved LID equivalents on cached device-list snapshots."""
        if self._device_list_store is None or not results:
            return
        now_ms = _now_ms()
        lid_by_queried_jid: dict[str, str] = {}
        queried_jids: list[str] = []
        for entry in results:
            if entry.lid_jid is not None:
                lid_by_queried_jid[entry.queried_jid] = entry.lid_jid
                queried_jids.append(entry.queried_jid)
        if not queried_jids:
            return
        existing = await self._device_list_store.get_user_devices_batch(
            queried_jids, now_ms
        )
        updates: list[WaDeviceListSnapshot] = []
        for index, queried_jid in enumerate(queried_jids):
            snapshot = existing[index]
            if snapshot is None:
                continue
            lid_jid = lid_by_queried_jid.get(queried_jid)
            if lid_jid is None or snapshot.alt_user_jid == lid_jid:
                continue
            updates.append(
                WaDeviceListSnapshot(
                    user_jid=snapshot.user_jid,
                    device_jids=snapshot.device_jids,
                    updated_at_ms=now_ms,
                    alt_user_jid=lid_jid,
                )
            )
        if updates:
            await self._device_list_store.upsert_user_devices_batch(updates)

    async def _collect_users_to_query(
        self,
        normalized_users: list[str],
        now_ms: int,
        cached_by_user: dict[str, Sequence[str]],
        store: WaDeviceListStore,
    ) -> list[str]:
        records = await store.get_user_devices_batch(normalized_users, now_ms)
        users_to_query: list[str] = []
        for index, user_jid in enumerate(normalized_users):
            record = records[index]
            if record is None:
                users_to_query.append(user_jid)
                continue
            cached_by_user[user_jid] = record.device_jids
        return users_to_query

    def _make_device_sync_request(
        self, user_jids: Sequence[str], sid: str
    ) -> BinaryNode:
        users = [
            BinaryNode(tag=WA_NODE_TAGS["USER"], attrs={"jid": jid})
            for jid in user_jids
        ]
        return _build_usync_iq(
            sid,
            [BinaryNode(tag=WA_NODE_TAGS["DEVICES"], attrs={"version": "2"})],
            users,
            self._host_domain,
        )

    def _make_lid_sync_request(self, user_jids: Sequence[str], sid: str) -> BinaryNode:
        users: list[BinaryNode] = []
        for jid in user_jids:
            user, _ = _split_jid(jid)
            users.append(
                BinaryNode(
                    tag=WA_NODE_TAGS["USER"],
                    attrs={"jid": jid},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["CONTACT"],
                            attrs={},
                            content=f"+{user}",
                        )
                    ],
                )
            )
        return _build_usync_iq(
            sid,
            [
                BinaryNode(tag=WA_NODE_TAGS["CONTACT"], attrs={}),
                BinaryNode(tag=WA_NODE_TAGS["LID"], attrs={}),
            ],
            users,
            self._host_domain,
        )

    def _parse_device_sync_response(
        self, node: BinaryNode, requested_users: Sequence[str]
    ) -> list[SignalDeviceListEntry]:
        assert_iq_result(node, "signal device sync")
        _log_usync_protocol_errors(
            _parse_usync_result_envelope(node), self._logger, "signal.deviceSync"
        )
        user_nodes = _iterate_usync_users(node)
        if user_nodes is None:
            raise ValueError("signal device sync response missing usync envelope")

        requested_set = set(requested_users)
        parsed: list[SignalDeviceListEntry] = []
        for user_node in user_nodes:
            user_jid = user_node.attrs.get("jid")
            if not user_jid:
                continue
            normalized_user_jid = self._try_normalize_user_jid(user_jid)
            if normalized_user_jid is None:
                self._logger.debug(
                    "signal device sync skipping user node with invalid jid",
                    {"jid": user_jid},
                )
                continue
            if normalized_user_jid not in requested_set:
                continue
            parsed.append(
                SignalDeviceListEntry(
                    jid=normalized_user_jid,
                    device_jids=self._parse_user_device_jids(
                        user_node, user_jid, normalized_user_jid
                    ),
                )
            )
        return parsed

    def _parse_lid_sync_response(
        self, node: BinaryNode, requested_users: Sequence[str]
    ) -> tuple[list[_ParsedLidSyncEntry], SignalLidSyncError | None]:
        assert_iq_result(node, "signal lid sync")
        envelope = _parse_usync_result_envelope(node)
        _log_usync_protocol_errors(envelope, self._logger, "signal.lidSync")
        user_nodes = _iterate_usync_users(node)
        if user_nodes is None:
            raise ValueError("signal lid sync response missing usync envelope")

        requested_set = set(requested_users)
        parsed: list[_ParsedLidSyncEntry] = []
        lid_user_errors: list[dict[str, str | None]] = []
        for user_node in user_nodes:
            raw_user_jid = user_node.attrs.get("jid")
            resolved_jid = (
                self._try_normalize_user_jid(raw_user_jid)
                if raw_user_jid is not None
                else None
            )
            pn_attr = user_node.attrs.get("pn_jid")
            pn_jid = (
                self._try_normalize_user_jid(pn_attr) if pn_attr is not None else None
            )
            phone_jid = pn_jid if pn_jid is not None else resolved_jid

            lid_node = find_node_child(user_node, WA_NODE_TAGS["LID"])
            lid_error_node = (
                find_node_child(lid_node, WA_NODE_TAGS["ERROR"])
                if lid_node is not None
                else None
            )
            if lid_error_node is not None:
                error_jid = resolved_jid if resolved_jid is not None else raw_user_jid
                lid_user_errors.append(
                    {
                        "jid": error_jid,
                        "code": lid_error_node.attrs.get("code"),
                        "text": lid_error_node.attrs.get("text"),
                    }
                )
            lid_error = (
                _to_lid_sync_error(lid_error_node)
                if lid_error_node is not None
                else None
            )
            lid_jid: str | None = None
            if lid_error_node is None and lid_node is not None:
                lid_val = lid_node.attrs.get("val")
                if lid_val is not None:
                    lid_jid = self._try_normalize_user_jid(lid_val)

            contact_nodes = get_node_children_by_tag(user_node, WA_NODE_TAGS["CONTACT"])
            matched = False
            for contact_node in contact_nodes:
                input_jid = self._recover_contact_jid(contact_node)
                if input_jid is None or input_jid not in requested_set:
                    continue
                matched = True
                status, outcome_error = self._resolve_lid_sync_outcome(
                    contact_node, input_jid, lid_jid, lid_error
                )
                parsed.append(
                    _ParsedLidSyncEntry(
                        jid=input_jid,
                        lid_jid=lid_jid,
                        phone_jid=phone_jid if phone_jid is not None else input_jid,
                        status=status,
                        error=outcome_error,
                    )
                )
            if matched:
                continue

            if resolved_jid is None:
                self._logger.debug(
                    "signal lid sync skipping user node with invalid jid",
                    {"jid": raw_user_jid},
                )
                continue
            requested_key: str | None = None
            if resolved_jid in requested_set:
                requested_key = resolved_jid
            elif pn_jid is not None and pn_jid in requested_set:
                requested_key = pn_jid
            if requested_key is None:
                self._logger.debug(
                    "signal lid sync unmatched user (no contact echo)",
                    {"jid": resolved_jid, "pnJid": pn_jid},
                )
                continue
            fallback_contact_node = find_node_child(user_node, WA_NODE_TAGS["CONTACT"])
            status, outcome_error = self._resolve_lid_sync_outcome(
                fallback_contact_node, requested_key, lid_jid, lid_error
            )
            parsed.append(
                _ParsedLidSyncEntry(
                    jid=requested_key,
                    lid_jid=lid_jid,
                    phone_jid=phone_jid if phone_jid is not None else requested_key,
                    status=status,
                    error=outcome_error,
                )
            )
        if lid_user_errors:
            self._logger.warn(
                "signal lid sync user errors",
                {
                    "droppedCount": len(lid_user_errors),
                    "totalExpected": len(requested_users),
                    "sample": lid_user_errors[:3],
                },
            )
        contact_protocol_error = envelope.errors.get(WA_NODE_TAGS["CONTACT"])
        if contact_protocol_error is None:
            contact_protocol_error = envelope.errors.get(WA_NODE_TAGS["LID"])
        protocol_error = (
            _to_lid_sync_protocol_error(contact_protocol_error)
            if contact_protocol_error is not None
            else None
        )
        return (parsed, protocol_error)

    def _recover_contact_jid(self, contact_node: BinaryNode) -> str | None:
        """Recover the queried phone JID from a ``<contact>`` echo."""
        echoed = get_node_text_content(contact_node)
        if not echoed:
            return None
        try:
            return parse_phone_jid(echoed)
        except ValueError:
            return None

    def _resolve_lid_sync_outcome(
        self,
        contact_node: BinaryNode | None,
        user_jid: str,
        lid_jid: str | None,
        lid_error: SignalLidSyncError | None,
    ) -> tuple[SignalLidSyncStatus, SignalLidSyncError | None]:
        """Classify one lookup from its ``<contact>`` node."""
        if contact_node is None:
            if lid_jid is not None:
                return ("in", None)
            return (
                ("error", lid_error) if lid_error is not None else ("unanswered", None)
            )
        if contact_node.attrs.get("type") == "invalid":
            return ("invalid", None)
        error_node = find_node_child(contact_node, WA_NODE_TAGS["ERROR"])
        if error_node is not None:
            self._logger.warn(
                "signal lid sync contact error",
                {
                    "jid": user_jid,
                    "code": error_node.attrs.get("code"),
                    "text": error_node.attrs.get("text"),
                },
            )
            return ("error", _to_lid_sync_error(error_node))
        if contact_node.attrs.get("type") == "in":
            return ("in", lid_error)
        if contact_node.attrs.get("type") == "out":
            return ("out", None)
        return ("error", lid_error) if lid_error is not None else ("unanswered", None)

    def _parse_user_device_jids(
        self, user_node: BinaryNode, raw_user_jid: str, normalized_user_jid: str
    ) -> list[str]:
        devices_node = find_node_child(user_node, WA_NODE_TAGS["DEVICES"])
        if devices_node is None:
            return []
        error_node = find_node_child(devices_node, WA_NODE_TAGS["ERROR"])
        if error_node is not None:
            self._logger.warn(
                "signal device sync user error",
                {
                    "jid": normalized_user_jid,
                    "code": error_node.attrs.get("code"),
                    "text": error_node.attrs.get("text"),
                },
            )
            return []

        device_list_node = find_node_child(devices_node, "device-list")
        if device_list_node is None:
            return []

        parsed_user, parsed_server = _split_jid(normalized_user_jid)
        raw_at_index = raw_user_jid.find("@")
        raw_server = (
            raw_user_jid[raw_at_index + 1 :]
            if 1 <= raw_at_index < len(raw_user_jid) - 1
            else parsed_server
        )
        device_jids: list[str] = []
        seen: set[str] = set()
        for device_node in get_node_children_by_tag(
            device_list_node, WA_NODE_TAGS["DEVICE"]
        ):
            device_id = _parse_js_int(device_node.attrs.get("id", ""))
            if device_id is None or device_id < 0 or abs(device_id) > 2**53 - 1:
                continue
            is_hosted = _is_hosted_device_id(device_id) or (
                device_node.attrs.get("is_hosted") == "true"
            )
            device_jid = _build_device_jid(
                parsed_user, parsed_server, device_id, raw_server, is_hosted
            )
            if device_jid not in seen:
                seen.add(device_jid)
                device_jids.append(device_jid)
        return device_jids

    def _normalize_users(self, user_jids: Sequence[str]) -> list[str]:
        normalized: list[str] = []
        dedup: set[str] = set()
        for jid in user_jids:
            normalized_jid = _to_user_jid(
                jid, canonicalize_signal_server=True, host_domain=self._host_domain
            )
            if normalized_jid in dedup:
                continue
            dedup.add(normalized_jid)
            normalized.append(normalized_jid)
        return normalized

    def _try_normalize_user_jid(self, jid: str) -> str | None:
        """Canonicalize a user JID, returning ``None`` for malformed input."""
        try:
            return _to_user_jid(
                jid, canonicalize_signal_server=True, host_domain=self._host_domain
            )
        except ValueError:
            return None
