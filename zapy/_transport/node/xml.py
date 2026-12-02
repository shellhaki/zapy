"""Binary node to XML text (mirrors ``src/transport/node/xml.ts``).

Trace logging only; never on the wire path.
"""

from __future__ import annotations

from zapy._transport.types import BinaryNode
from zapy._util.bytes import bytes_to_base64

_INDENT = "    "

_ESCAPES = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;"}


def _escape_xml(value: str) -> str:
    return "".join(_ESCAPES.get(char, char) for char in value)


def _render_node(node: BinaryNode, depth: int) -> str:
    indent = _INDENT * depth
    attrs = "".join(f" {key}='{_escape_xml(val)}'" for key, val in node.attrs.items())
    content = node.content
    if content is None:
        return f"{indent}<{node.tag}{attrs}/>"
    if isinstance(content, str):
        return f"{indent}<{node.tag}{attrs}>{_escape_xml(content)}</{node.tag}>"
    if isinstance(content, (bytes, bytearray)):
        return f"{indent}<{node.tag}{attrs}>{bytes_to_base64(content)}</{node.tag}>"
    if not content:
        return f"{indent}<{node.tag}{attrs}/>"
    children = "\n".join(_render_node(child, depth + 1) for child in content)
    return f"{indent}<{node.tag}{attrs}>\n{children}\n{indent}</{node.tag}>"


def format_binary_node_as_xml(node: BinaryNode) -> str:
    """Render a node as indented XML (attribute order preserved)."""
    return _render_node(node, 0)
