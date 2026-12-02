"""Binary node tree (mirrors ``src/transport/types.ts``)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class BinaryNode:
    """A WhatsApp binary-protocol node.

    ``content`` is ``bytes`` for binary payloads, ``str`` for hand-built text,
    a list of child nodes, or ``None`` when absent. Decoded nodes always carry
    ``bytes`` (never ``str``), matching the TS decoder.
    """

    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    content: bytes | str | list["BinaryNode"] | None = None
