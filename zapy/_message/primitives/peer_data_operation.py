"""Peer data operation requests.

Mirrors ``src/message/primitives/peer-data-operation.ts``.

Protocol messages are plain ``dict`` trees; the publish path
(``PublishProtocolMessageToDeviceFn`` from
``zapy._message.messaging.key_protocol``) takes dicts.

TEMPORARY (sibling layers not yet ported): :func:`_to_user_jid` is a verbatim
implementation of the used part of ``src/protocol/jid.ts``. It moves to
``zapy._protocol.jid`` once that lands.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from typing import Protocol

from zapy._auth.types import WaAuthCredentials
from zapy._infra.log import Logger
from zapy._message.encode.content import MessageDict
from zapy._proto import WAProto_pb2
from zapy._util.collections import set_bounded_map_entry

_DEFAULT_TIMEOUT_MS = 30_000
_DEFAULT_MAX_PENDING = 256


def _to_user_jid(jid: str) -> str:
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    colon_index = jid.find(":")
    if colon_index == -1 or colon_index > at_index:
        return jid
    if not jid[colon_index + 1 : at_index].isdigit():
        raise ValueError(f"invalid jid device: {jid}")
    return f"{jid[:colon_index]}@{jid[at_index + 1 :]}"


def _pdo_request_message_type() -> int:
    return int(
        WAProto_pb2.Message.ProtocolMessage.Type.Value(
            "PEER_DATA_OPERATION_REQUEST_MESSAGE"
        )
    )


def _pdo_response_message_type() -> int:
    return int(
        WAProto_pb2.Message.ProtocolMessage.Type.Value(
            "PEER_DATA_OPERATION_REQUEST_RESPONSE_MESSAGE"
        )
    )


class PublishProtocolMessageResult(Protocol):
    """Structural publish receipt.

    ``WaMessagePublishResult`` travels with ``zapy._client``.
    """

    @property
    def id(self) -> str: ...


@dataclass(frozen=True, slots=True)
class PublishProtocolMessageOptions:
    """Mirrors the ``options`` param of ``PublishProtocolMessageToDeviceFn``."""

    id: str | None = None
    push_priority: str | None = None


PublishProtocolMessageToDeviceFn = Callable[
    [str, MessageDict, PublishProtocolMessageOptions],
    Awaitable[PublishProtocolMessageResult],
]


@dataclass(frozen=True, slots=True)
class PeerDataOperationRequesterOptions:
    logger: Logger
    publish_protocol_message_to_device: PublishProtocolMessageToDeviceFn
    get_current_credentials: Callable[[], WaAuthCredentials | None]
    generate_outgoing_message_id: Callable[[], Awaitable[str]]
    subscribe_to_protocol_message: Callable[[Callable[[Any], None]], Callable[[], None]]
    default_timeout_ms: int | None = None
    max_pending: int | None = None


@dataclass(frozen=True, slots=True)
class PeerDataOperationSendResult:
    message_id: str = ""


@dataclass
class _PendingPdo:
    future: asyncio.Future[list[dict[str, Any]]]
    timeout_handle: asyncio.TimerHandle


def _build_request_protocol_message(
    request_type: int, body: dict[str, Any]
) -> MessageDict:
    message = dict(body)
    message["peerDataOperationRequestType"] = request_type
    return {
        "type": _pdo_request_message_type(),
        "peerDataOperationRequestMessage": message,
    }


class PeerDataOperationRequester:
    """Correlates peer data operation requests with their responses by stanza id."""

    def __init__(self, options: PeerDataOperationRequesterOptions) -> None:
        self._logger = options.logger
        self._publish = options.publish_protocol_message_to_device
        self._get_current_credentials = options.get_current_credentials
        self._generate_outgoing_message_id = options.generate_outgoing_message_id
        self._default_timeout_ms = (
            options.default_timeout_ms
            if options.default_timeout_ms is not None
            else _DEFAULT_TIMEOUT_MS
        )
        self._max_pending = (
            options.max_pending
            if options.max_pending is not None
            else _DEFAULT_MAX_PENDING
        )
        self._pending: dict[str, _PendingPdo] = {}
        options.subscribe_to_protocol_message(self._on_protocol_message)

    def _on_protocol_message(self, event: Any) -> None:
        if isinstance(event, dict):
            protocol_message = event.get("protocolMessage")
            key = event.get("key")
        else:
            protocol_message = getattr(event, "protocol_message", None)
            key = getattr(event, "key", None)
        if not isinstance(protocol_message, dict):
            return
        if protocol_message.get("type") != _pdo_response_message_type():
            return
        response = protocol_message.get("peerDataOperationRequestResponseMessage")
        if not isinstance(response, dict):
            return
        stanza_id = response.get("stanzaId")
        results = response.get("peerDataOperationResult") or []
        if not stanza_id:
            self._logger.debug(
                "pdo response without stanzaId",
                {
                    "from": key.get("remoteJid") if isinstance(key, dict) else None,
                    "resultCount": len(results),
                },
            )
            return
        entry = self._pending.pop(stanza_id, None)
        if entry is None:
            self._logger.debug(
                "pdo response for unknown stanzaId",
                {"stanzaId": stanza_id, "resultCount": len(results)},
            )
            return
        entry.timeout_handle.cancel()
        if not entry.future.done():
            entry.future.set_result(list(results))

    async def request(
        self,
        request_type: int,
        body: dict[str, Any],
        timeout_ms: int | None = None,
    ) -> list[dict[str, Any]]:
        """Publish a request and resolve with the matching response results."""
        message_id = await self._generate_outgoing_message_id()
        limit_ms = timeout_ms if timeout_ms is not None else self._default_timeout_ms
        loop = asyncio.get_running_loop()
        future: asyncio.Future[list[dict[str, Any]]] = loop.create_future()

        def on_timeout() -> None:
            if self._pending.pop(message_id, None) is None:
                return
            self._logger.debug(
                "pdo request timed out",
                {"messageId": message_id, "timeoutMs": limit_ms, "type": request_type},
            )
            if not future.done():
                future.set_exception(
                    ValueError(
                        "peer data operation timed out "
                        f"after {limit_ms}ms (id={message_id})"
                    )
                )

        handle = loop.call_later(limit_ms / 1000, on_timeout)
        pending = _PendingPdo(future=future, timeout_handle=handle)

        def on_evict(evicted_key: Any, evicted: _PendingPdo) -> None:
            evicted.timeout_handle.cancel()
            self._logger.warn(
                "pdo pending entry evicted: capacity reached",
                {"evictedId": evicted_key, "maxPending": self._max_pending},
            )
            if not evicted.future.done():
                evicted.future.set_exception(
                    ValueError(
                        "peer data operation evicted "
                        f"from pending map (id={evicted_key})"
                    )
                )

        set_bounded_map_entry(
            self._pending, message_id, pending, self._max_pending, on_evict
        )

        async def do_publish() -> None:
            try:
                await self._publish_request(request_type, body, message_id)
            except Exception as error:
                handle.cancel()
                if (
                    self._pending.pop(message_id, None) is not None
                    and not future.done()
                ):
                    future.set_exception(
                        error
                        if isinstance(error, Exception)
                        else ValueError(str(error))
                    )

        loop.create_task(do_publish())
        try:
            return await future
        finally:
            handle.cancel()

    async def send(
        self, request_type: int, body: dict[str, Any]
    ) -> PeerDataOperationSendResult:
        """Publish a request without waiting for its response."""
        message_id = await self._generate_outgoing_message_id()
        published_id = await self._publish_request(request_type, body, message_id)
        return PeerDataOperationSendResult(message_id=published_id)

    async def _publish_request(
        self, request_type: int, body: dict[str, Any], message_id: str
    ) -> str:
        credentials = self._get_current_credentials()
        me_jid = credentials.me_jid if credentials is not None else None
        if not me_jid:
            raise ValueError("peer data operation requires current me jid")
        result = await self._publish(
            _to_user_jid(me_jid),
            _build_request_protocol_message(request_type, body),
            PublishProtocolMessageOptions(id=message_id, push_priority="high_force"),
        )
        return result.id


def create_peer_data_operation_requester(
    options: PeerDataOperationRequesterOptions,
) -> PeerDataOperationRequester:
    """Create a peer data operation requester."""
    return PeerDataOperationRequester(options)
