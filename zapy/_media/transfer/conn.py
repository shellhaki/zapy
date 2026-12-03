"""``media_conn`` IQ response parser (mirrors ``src/media/transfer/conn.ts``)."""

from __future__ import annotations

from zapy._media.types import WaMediaConn, WaMediaConnHost
from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._transport.node.helpers import (
    find_node_child,
    get_node_children_by_tag,
)
from zapy._transport.node.query import assert_iq_result
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int


def parse_media_conn_response(node: BinaryNode, now_ms: int) -> WaMediaConn:
    """Parse a ``media_conn`` IQ response into auth token, expiry, and hosts."""
    assert_iq_result(node, "media_conn")

    media_conn_node = find_node_child(node, WA_NODE_TAGS["MEDIA_CONN"])
    if media_conn_node is None:
        raise ValueError("media_conn response is missing media_conn node")

    auth = media_conn_node.attrs.get("auth")
    if not auth:
        raise ValueError("media_conn response is missing auth")
    ttl = parse_optional_int(media_conn_node.attrs.get("ttl")) or 0
    if ttl <= 0:
        raise ValueError("media_conn response has invalid ttl")

    expires_at_ms = ttl * 1_000 if ttl >= 1_000_000_000 else now_ms + ttl * 1_000
    hosts: list[WaMediaConnHost] = []
    for host in get_node_children_by_tag(media_conn_node, WA_NODE_TAGS["HOST"]):
        hostname = host.attrs.get("hostname")
        if hostname:
            hosts.append(
                WaMediaConnHost(
                    hostname=hostname,
                    is_fallback=host.attrs.get("type") == "fallback",
                )
            )
    if len(hosts) == 0:
        raise ValueError("media_conn response contains no hosts")

    return WaMediaConn(auth=auth, expires_at_ms=expires_at_ms, hosts=tuple(hosts))


__all__ = ["parse_media_conn_response"]
