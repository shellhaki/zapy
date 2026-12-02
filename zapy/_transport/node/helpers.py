"""Node tree helpers (mirrors ``src/transport/node/helpers.ts``)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from zapy._crypto.core.random import random_fill
from zapy._transport.types import BinaryNode
from zapy._util.bytes import base64_to_bytes_checked, encode_utf8_text


def get_node_children(node: BinaryNode) -> list[BinaryNode]:
    """Child nodes, or an empty list when content is not a node list."""
    if isinstance(node.content, list):
        return node.content
    return []


def find_node_child(node: BinaryNode, tag: str) -> BinaryNode | None:
    """First child with ``tag``."""
    if not isinstance(node.content, list):
        return None
    for child in node.content:
        if child.tag == tag:
            return child
    return None


def get_first_node_child(node: BinaryNode) -> BinaryNode | None:
    """First child, if any."""
    children = get_node_children(node)
    return children[0] if children else None


def get_node_children_by_tag(node: BinaryNode, tag: str) -> list[BinaryNode]:
    """All children with ``tag``."""
    if not isinstance(node.content, list):
        return []
    return [child for child in node.content if child.tag == tag]


def get_node_children_by_tag_from_children(
    node: BinaryNode, tag: str
) -> list[BinaryNode]:
    """All grandchildren with ``tag`` (one level below each child)."""
    if not isinstance(node.content, list):
        return []
    found: list[BinaryNode] = []
    for child in node.content:
        if not isinstance(child.content, list):
            continue
        for grandchild in child.content:
            if grandchild.tag == tag:
                found.append(grandchild)
    return found


def get_node_children_tags(node: BinaryNode) -> list[str]:
    """Tags of every child, in order."""
    if not isinstance(node.content, list) or not node.content:
        return []
    return [child.tag for child in node.content]


def get_node_children_non_empty_attr_values_by_tag(
    node: BinaryNode, tag: str, attr: str
) -> list[str]:
    """Non-empty ``attr`` values of children tagged ``tag``."""
    values: list[str] = []
    for child in get_node_children(node):
        if child.tag != tag:
            continue
        value = child.attrs.get(attr)
        if value:
            values.append(value)
    return values


def get_node_children_non_empty_utf8_by_tag(
    node: BinaryNode, tag: str, field: str
) -> list[str]:
    """Non-empty UTF-8 contents of children tagged ``tag``."""
    values: list[str] = []
    for child in get_node_children(node):
        if child.tag != tag:
            continue
        raw = child.content
        if raw is None:
            continue
        if isinstance(raw, (bytes, bytearray)) and len(raw) == 0:
            continue
        raw_bytes = decode_node_content_utf8_or_bytes(raw, field)
        text = raw_bytes.decode("utf-8", errors="replace")
        if not text:
            continue
        values.append(text)
    return values


def find_node_children_by_tags(
    node: BinaryNode, tags: list[str]
) -> list[BinaryNode | None]:
    """First matching child per tag, in tag order."""
    return [find_node_child(node, tag) for tag in tags]


def has_node_child(node: BinaryNode, tag: str) -> bool:
    """Whether a child with ``tag`` exists."""
    return find_node_child(node, tag) is not None


def decode_node_content_utf8_or_bytes(
    value: bytes | bytearray | str | list[BinaryNode] | None, field: str
) -> bytes:
    """Binary content as bytes, encoding text as UTF-8. Throws otherwise."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        return encode_utf8_text(value)
    raise ValueError(f"node {field} has no binary content")


def get_node_text_content(node: BinaryNode | None) -> str | None:
    """Text content of a node, or ``None`` when absent or not text."""
    if node is None:
        return None
    if isinstance(node.content, (bytes, bytearray)):
        return bytes(node.content).decode("utf-8", errors="replace")
    if isinstance(node.content, str):
        return node.content
    return None


def get_node_bytes_content(node: BinaryNode | None) -> bytes | None:
    """Raw bytes content, or ``None`` when the node carries text/children."""
    if node is not None and isinstance(node.content, (bytes, bytearray)):
        return bytes(node.content)
    return None


def decode_node_content_base64_or_bytes(
    value: bytes | bytearray | str | list[BinaryNode] | None, field: str
) -> bytes:
    """Base64 text or raw bytes as bytes. Throws on missing content."""
    if value is None:
        raise ValueError(f"missing binary node content for {field}")
    if isinstance(value, str):
        return base64_to_bytes_checked(value, field)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    raise ValueError(f"missing binary node content for {field}")


def _format_node_id_prefix(seed: bytes) -> str:
    left = ((seed[0] << 8) | seed[1]) & 0xFFFFFFFF
    right = ((seed[2] << 8) | seed[3]) & 0xFFFFFFFF
    return f"{left}.{right}-"


@dataclass
class NodeIdGenerator:
    """Stanza id generator: random ``<left>.<right>-`` prefix plus a counter."""

    prefix: str
    next: Callable[[], str]
    next_system: Callable[[], str] | None = None


def create_node_id_generator() -> NodeIdGenerator:
    """Create a web-style id generator (synchronous; randomness is fast)."""
    seed = bytearray(4)
    random_fill(seed)
    prefix = _format_node_id_prefix(bytes(seed))
    counter = 0

    def next_id() -> str:
        nonlocal counter
        counter += 1
        return f"{prefix}{counter}"

    return NodeIdGenerator(prefix=prefix, next=next_id)


def create_mobile_node_id_generator() -> NodeIdGenerator:
    """Create an Android-style id generator (``0`` + hex, wrapping at 16 bits)."""
    feature_counter = 0
    system_counter = 0

    def next_id() -> str:
        nonlocal feature_counter
        current = f"0{feature_counter:x}"
        feature_counter = (feature_counter + 1) & 0xFFFF
        return current

    def next_system_id() -> str:
        nonlocal system_counter
        system_counter = (system_counter + 1) & 0xFFFF
        return f"{system_counter:x}"

    return NodeIdGenerator(prefix="0", next=next_id, next_system=next_system_id)
