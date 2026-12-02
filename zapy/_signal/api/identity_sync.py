"""Identity-key fetch and persist (mirrors ``SignalIdentitySyncApi``).

TEMPORARY (sibling layers not yet ported): ``_parse_signal_address_from_jid``,
``_canonicalize_signal_jid`` and ``_PromiseDedup`` below are verbatim ports of
the matching ``src/protocol/jid.ts`` and ``src/infra/perf/PromiseDedup.ts``
pieces. They move to their canonical modules once those land.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any, TypeVar, cast

from zapy._crypto.core.keys import to_serialized_pub_key
from zapy._infra.log import Logger
from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._signal.api.codec import decode_exact_length, parse_uint
from zapy._signal.types import SignalAddress
from zapy._signal.api.constants import (
    SIGNAL_KEY_BUNDLE_TYPE_LENGTH,
    SIGNAL_KEY_DATA_LENGTH,
)
from zapy._store.contracts.identity import WaIdentityStore
from zapy._transport.node.helpers import find_node_child, get_node_children_by_tag
from zapy._transport.node.query import assert_iq_result
from zapy._transport.types import BinaryNode

T = TypeVar("T")

QueryFn = Callable[[BinaryNode, float | None], Awaitable[BinaryNode]]

_LID_SERVER: str = "lid"
_HOSTED_SERVER: str = "hosted"
_HOSTED_LID_SERVER: str = "hosted.lid"
_SIGNAL_FETCH_KEY_BUNDLES_TIMEOUT_MS: float = 20_000


def _find_at_index(jid: str) -> int:
    """Index of ``@``, throwing on malformed JIDs."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    return at_index


def _parse_signal_address_from_jid(jid: str) -> SignalAddress:
    """Parse a JID into a ``(user, server, device)`` Signal address."""
    at_index = _find_at_index(jid)
    colon_index = jid.find(":")
    server = jid[at_index + 1 :]
    if colon_index == -1 or colon_index > at_index:
        return SignalAddress(user=jid[:at_index], server=server, device=0)
    if colon_index >= at_index - 1:
        raise ValueError(f"invalid jid device: {jid}")
    device = 0
    for char in jid[colon_index + 1 : at_index]:
        if char < "0" or char > "9":
            raise ValueError(f"invalid jid device: {jid}")
        device = device * 10 + (ord(char) - 48)
        if device > 2**53 - 1:
            raise ValueError(f"invalid jid device: {jid}")
    return SignalAddress(user=jid[:colon_index], server=server, device=device)


def _canonicalize_signal_server(server: str, host_domain: str) -> str:
    """Map hosted-account server variants back to their canonical server."""
    if server == _HOSTED_SERVER:
        return host_domain
    if server == _HOSTED_LID_SERVER:
        return _LID_SERVER
    return server


def _canonicalize_signal_jid(jid: str, host_domain: str) -> str:
    """Rewrite a JID with its server canonicalized for Signal session lookup."""
    address = _parse_signal_address_from_jid(jid)
    server = _canonicalize_signal_server(
        address.server if address.server is not None else host_domain, host_domain
    )
    if address.device == 0:
        return f"{address.user}@{server}"
    return f"{address.user}:{address.device}@{server}"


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


@dataclass(frozen=True, slots=True)
class SignalIdentitySyncEntry:
    """One resolved identity key for a requested JID."""

    jid: str
    identity: bytes
    type: int | None = None


@dataclass(frozen=True, slots=True)
class _RemoteIdentityEntry:
    """One ``(address, identity key)`` pair for the identity store."""

    address: SignalAddress
    identity_key: bytes


class SignalIdentitySyncApi:
    """Fetches identity keys from the server and persists them.

    Concurrent calls for the same JID set share one server query.

    Example:
        >>> api = SignalIdentitySyncApi(logger=logger, query=send_iq)
        >>> entries = await api.sync_identity_keys(["5511999999999:1@s.whatsapp.net"])
    """

    def __init__(
        self,
        logger: Logger,
        query: QueryFn,
        identity_store: WaIdentityStore | None = None,
        default_timeout_ms: float | None = None,
        host_domain: str | None = None,
    ) -> None:
        self._logger = logger
        self._query = query
        self._identity_store = identity_store
        self._default_timeout_ms = (
            _SIGNAL_FETCH_KEY_BUNDLES_TIMEOUT_MS
            if default_timeout_ms is None
            else default_timeout_ms
        )
        self._host_domain = (
            _defaults.HOST_DOMAIN if host_domain is None else host_domain
        )
        self._sync_dedup = _PromiseDedup()

    async def sync_identity_keys(
        self,
        target_jids: Sequence[str],
        timeout_ms: float | None = None,
    ) -> list[SignalIdentitySyncEntry]:
        """Fetch and persist identity keys; one entry per resolved JID."""
        effective_timeout = (
            self._default_timeout_ms if timeout_ms is None else timeout_ms
        )
        dedup_key = f"{effective_timeout}:{','.join(target_jids)}"

        async def run() -> list[SignalIdentitySyncEntry]:
            return await self._sync_identity_keys_internal(
                list(target_jids), effective_timeout
            )

        return await self._sync_dedup.run(dedup_key, run)

    async def _sync_identity_keys_internal(
        self, target_jids: list[str], timeout_ms: float
    ) -> list[SignalIdentitySyncEntry]:
        normalized_targets: list[str] = []
        seen: set[str] = set()
        for target in target_jids:
            normalized = _canonicalize_signal_jid(target, self._host_domain)
            if normalized in seen:
                continue
            seen.add(normalized)
            normalized_targets.append(normalized)
        if not normalized_targets:
            return []

        users = [
            BinaryNode(tag=WA_NODE_TAGS["USER"], attrs={"jid": jid})
            for jid in normalized_targets
        ]

        self._logger.debug(
            "signal identity sync request",
            {"targets": len(normalized_targets), "timeoutMs": timeout_ms},
        )
        response = await self._query(
            BinaryNode(
                tag=WA_NODE_TAGS["IQ"],
                attrs={
                    "to": self._host_domain,
                    "type": WA_IQ_TYPES["GET"],
                    "xmlns": WA_XMLNS["SIGNAL"],
                },
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["IDENTITY"],
                        attrs={},
                        content=users,
                    )
                ],
            ),
            timeout_ms,
        )

        entries = self._parse_identity_sync_response(response, normalized_targets)
        if self._identity_store is not None and entries:
            await self._identity_store.set_remote_identities(
                [
                    _RemoteIdentityEntry(
                        address=_parse_signal_address_from_jid(entry.jid),
                        identity_key=to_serialized_pub_key(entry.identity),
                    )
                    for entry in entries
                ]
            )
        self._logger.debug(
            "signal identity sync success",
            {"requested": len(normalized_targets), "synced": len(entries)},
        )
        return entries

    def _parse_identity_sync_response(
        self, node: BinaryNode, requested_jids: Sequence[str]
    ) -> list[SignalIdentitySyncEntry]:
        assert_iq_result(node, "identity sync")

        list_node = find_node_child(node, WA_NODE_TAGS["LIST"])
        if list_node is None:
            raise ValueError("identity sync response missing list node")

        requested = set(requested_jids)
        user_nodes = get_node_children_by_tag(list_node, WA_NODE_TAGS["USER"])
        parsed: list[SignalIdentitySyncEntry] = []
        for user_node in user_nodes:
            raw_jid = user_node.attrs.get("jid", "")
            jid = (
                _canonicalize_signal_jid(raw_jid, self._host_domain) if raw_jid else ""
            )
            if not jid or jid not in requested:
                continue
            error_node = find_node_child(user_node, WA_NODE_TAGS["ERROR"])
            if error_node is not None:
                self._logger.warn(
                    "signal identity sync user error",
                    {
                        "jid": jid,
                        "code": error_node.attrs.get("code"),
                        "text": error_node.attrs.get("text"),
                    },
                )
                continue

            identity_node = find_node_child(user_node, WA_NODE_TAGS["IDENTITY"])
            if identity_node is None:
                raise ValueError(f"identity sync user missing identity node for {jid}")
            type_node = find_node_child(user_node, WA_NODE_TAGS["TYPE"])

            identity = decode_exact_length(
                identity_node.content,
                "identity sync identity",
                SIGNAL_KEY_DATA_LENGTH,
            )
            parsed_type: int | None = None
            if type_node is not None:
                parsed_type = parse_uint(
                    decode_exact_length(
                        type_node.content,
                        "identity sync type",
                        SIGNAL_KEY_BUNDLE_TYPE_LENGTH,
                    ),
                    "identity sync type",
                )

            parsed.append(
                SignalIdentitySyncEntry(jid=jid, identity=identity, type=parsed_type)
            )
        return parsed
