"""Usync node builders (mirrors ``src/transport/node/builders/usync.ts``).

TEMPORARY: the ``WA_USYNC_*`` tables and ``log_usync_protocol_errors`` below
are verbatim copies of ``src/protocol/usync.ts`` /
``src/transport/node/usync.ts``. They move to ``zapy._protocol`` once that
layer lands; the call-site shapes already match the canonical ones.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._transport.node.helpers import find_node_child, get_node_children_by_tag
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int

# Verbatim ``src/protocol/usync.ts``.
WA_USYNC_MODES: dict[str, str] = {"QUERY": "query"}
WA_USYNC_CONTEXTS: dict[str, str] = {
    "INTERACTIVE": "interactive",
    "NOTIFICATION": "notification",
}
WA_USYNC_DEFAULTS: dict[str, str] = {"INDEX": "0", "LAST": "true"}


class LoggerLike(Protocol):
    """Minimal logger surface used by ``log_usync_protocol_errors``."""

    def warn(self, message: str, context: dict[str, Any] | None = None) -> None: ...


@dataclass(frozen=True, slots=True)
class BuildUsyncUserNodeInput:
    """One ``<user>`` entry: JID (omitted for username lookups) plus extras."""

    jid: str | None = None
    attrs: dict[str, str] | None = None
    content: bytes | str | list[BinaryNode] | None = None


@dataclass(frozen=True, slots=True)
class BuildUsyncIqInput:
    """Full usync query: sid, protocol nodes, and target users."""

    sid: str = ""
    query_protocol_nodes: tuple[BinaryNode, ...] = ()
    users: tuple[BuildUsyncUserNodeInput, ...] = ()
    mode: str | None = None
    context: str | None = None
    index: str | None = None
    last: str | None = None
    host_domain: str | None = None


def build_usync_user_node(input: BuildUsyncUserNodeInput) -> BinaryNode:
    """Build one ``<user [jid]>`` entry of a usync ``<list>``."""
    attrs: dict[str, str] = dict(input.attrs) if input.attrs else {}
    if input.jid is not None:
        attrs["jid"] = input.jid
    return BinaryNode(tag=WA_NODE_TAGS["USER"], attrs=attrs, content=input.content)


def iterate_usync_users(result: BinaryNode) -> list[BinaryNode] | None:
    """Return the ``<user>`` entries of a usync result, or ``None``."""
    usync_node = find_node_child(result, WA_NODE_TAGS["USYNC"])
    if usync_node is None:
        return None
    list_node = find_node_child(usync_node, WA_NODE_TAGS["LIST"])
    if list_node is None:
        return None
    return get_node_children_by_tag(list_node, WA_NODE_TAGS["USER"])


@dataclass(frozen=True, slots=True)
class WaUsyncProtocolError:
    """Per-protocol error envelope inside a usync result."""

    code: int | None = None
    text: str | None = None
    backoff_seconds: int | None = None


@dataclass(frozen=True, slots=True)
class WaUsyncResultEnvelope:
    """Per-protocol errors plus refresh hints of a usync result."""

    errors: dict[str, WaUsyncProtocolError] = field(default_factory=dict)
    refresh: dict[str, int] = field(default_factory=dict)


_EMPTY_ENVELOPE: WaUsyncResultEnvelope = WaUsyncResultEnvelope()


def parse_usync_result_envelope(result: BinaryNode) -> WaUsyncResultEnvelope:
    """Walk a usync IQ result into per-protocol errors plus refresh hints."""
    usync_node = find_node_child(result, WA_NODE_TAGS["USYNC"])
    if usync_node is None:
        return _EMPTY_ENVELOPE
    result_node = find_node_child(usync_node, "result")
    if result_node is None or not isinstance(result_node.content, list):
        return _EMPTY_ENVELOPE
    errors: dict[str, WaUsyncProtocolError] = {}
    refresh: dict[str, int] = {}
    for proto_node in result_node.content:
        error_node = find_node_child(proto_node, WA_NODE_TAGS["ERROR"])
        if error_node is not None:
            errors[proto_node.tag] = WaUsyncProtocolError(
                code=parse_optional_int(error_node.attrs.get("code")),
                text=error_node.attrs.get("text"),
                backoff_seconds=parse_optional_int(error_node.attrs.get("backoff")),
            )
            continue
        refresh_seconds = parse_optional_int(proto_node.attrs.get("refresh"))
        if refresh_seconds is not None:
            refresh[proto_node.tag] = refresh_seconds
    return WaUsyncResultEnvelope(errors=errors, refresh=refresh)


def log_usync_protocol_errors(
    envelope: WaUsyncResultEnvelope, logger: LoggerLike, context: str
) -> None:
    """Warn once per errored usync protocol (mirrors ``usync.ts``)."""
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


def build_usync_iq(input: BuildUsyncIqInput) -> BinaryNode:
    """Build the ``<usync><query/><list/></>`` IQ for one sid."""
    protocols = list(input.query_protocol_nodes)
    if len(protocols) == 0:
        raise ValueError("usync query must include at least one protocol node")
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        input.host_domain or _defaults.HOST_DOMAIN,
        WA_XMLNS["USYNC"],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["USYNC"],
                attrs={
                    "sid": input.sid,
                    "index": input.index or WA_USYNC_DEFAULTS["INDEX"],
                    "last": input.last or WA_USYNC_DEFAULTS["LAST"],
                    "mode": input.mode or WA_USYNC_MODES["QUERY"],
                    "context": input.context or WA_USYNC_CONTEXTS["INTERACTIVE"],
                },
                content=[
                    BinaryNode(tag=WA_NODE_TAGS["QUERY"], attrs={}, content=protocols),
                    BinaryNode(
                        tag=WA_NODE_TAGS["LIST"],
                        attrs={},
                        content=[build_usync_user_node(user) for user in input.users],
                    ),
                ],
            )
        ],
    )


__all__ = [
    "BuildUsyncIqInput",
    "BuildUsyncUserNodeInput",
    "WA_USYNC_CONTEXTS",
    "WA_USYNC_DEFAULTS",
    "WA_USYNC_MODES",
    "WaUsyncProtocolError",
    "WaUsyncResultEnvelope",
    "build_usync_iq",
    "build_usync_user_node",
    "iterate_usync_users",
    "log_usync_protocol_errors",
    "parse_usync_result_envelope",
]
