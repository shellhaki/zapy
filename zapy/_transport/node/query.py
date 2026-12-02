"""IQ stanza helpers (mirrors ``src/transport/node/query.ts``)."""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable

from zapy._infra.log import Logger
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS
from zapy._transport.node.helpers import find_node_child
from zapy._transport.types import BinaryNode
from zapy._util.primitives import to_error


def build_iq_node(
    iq_type: str,
    to: str,
    xmlns: str,
    content: bytes | str | list[BinaryNode] | None = None,
    attrs: dict[str, str] | None = None,
) -> BinaryNode:
    """Build an ``<iq type=get|set>`` stanza (the caller owns the ``id``)."""
    merged = dict(attrs) if attrs else {}
    merged.update({"to": to, "type": iq_type, "xmlns": xmlns})
    if content is None:
        return BinaryNode(tag=WA_NODE_TAGS["IQ"], attrs=merged)
    return BinaryNode(tag=WA_NODE_TAGS["IQ"], attrs=merged, content=content)


def parse_iq_error(node: BinaryNode) -> dict[str, object]:
    """Read the ``code``/``text`` envelope plus numeric ``code`` when parseable."""
    error_node = find_node_child(node, WA_NODE_TAGS["ERROR"])
    if error_node is not None:
        code = error_node.attrs.get("code", node.attrs.get("type", "unknown"))
        text = error_node.attrs.get("text", error_node.attrs.get("type", "unknown"))
    else:
        code = node.attrs.get("type", "unknown")
        text = "unknown"
    # Mirrors `Number.parseInt(code, 10)`: leading run of digits, else unset.
    numeric_match = re.match(r"\s*[+-]?\d+", str(code))
    numeric_code: int | None = int(numeric_match.group(0)) if numeric_match else None
    result: dict[str, object] = {"code": code, "text": text}
    if numeric_code is not None:
        result["numericCode"] = numeric_code
    return result


def assert_iq_result(node: BinaryNode, context: str) -> None:
    """Throw unless ``node`` is a successful IQ result."""
    if node.tag != WA_NODE_TAGS["IQ"]:
        raise ValueError(f"{context} returned non-iq node ({node.tag})")
    if node.attrs.get("type") == WA_IQ_TYPES["RESULT"]:
        return
    error = parse_iq_error(node)
    raise ValueError(f"{context} iq failed ({error['code']}: {error['text']})")


async def query_with_context(
    query: Callable[[BinaryNode, float], Awaitable[BinaryNode]],
    logger: Logger,
    context: str,
    node: BinaryNode,
    timeout_ms: float,
    context_data: dict[str, object] | None = None,
) -> BinaryNode:
    """Run ``query``, logging failures with a ``context`` label before rethrowing."""
    try:
        return await query(node, timeout_ms)
    except Exception as error:
        normalized = to_error(error)
        logger.warn(
            "query failed",
            {
                "context": context,
                "message": normalized.args[0] if normalized.args else "",
                "tag": node.tag,
                "id": node.attrs.get("id"),
                "type": node.attrs.get("type"),
                **(context_data or {}),
            },
        )
        raise normalized from error
