"""Port of ``src/transport/binary/__tests__/codec-golden.test.ts``.

Fixtures are vendored verbatim from the TS oracle's ``codec-golden.json``
into ``tests/vectors/codec_golden.json``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from zapy._transport.binary import decode_binary_node, encode_binary_node
from zapy._transport.types import BinaryNode
from zapy._util.bytes import bytes_to_hex, hex_to_bytes

_FIXTURES: list[dict[str, Any]] = json.loads(
    (Path(__file__).parents[2] / "vectors" / "codec_golden.json").read_text(
        encoding="utf-8"
    )
)


def _to_node(spec: dict[str, Any]) -> BinaryNode:
    content = spec.get("content")
    if content is None:
        return BinaryNode(tag=spec["tag"], attrs=dict(spec["attrs"]))
    if isinstance(content, str):
        return BinaryNode(tag=spec["tag"], attrs=dict(spec["attrs"]), content=content)
    if isinstance(content, list):
        return BinaryNode(
            tag=spec["tag"],
            attrs=dict(spec["attrs"]),
            content=[_to_node(child) for child in content],
        )
    return BinaryNode(
        tag=spec["tag"],
        attrs=dict(spec["attrs"]),
        content=hex_to_bytes(content["$bytes"]),
    )


def test_encoder_matches_golden_fixtures_byte_for_byte() -> None:
    assert len(_FIXTURES) >= 16
    for fixture in _FIXTURES:
        encoded = encode_binary_node(_to_node(fixture["node"]))
        assert bytes_to_hex(encoded) == fixture["hex"], f"fixture: {fixture['name']}"


def test_golden_fixtures_survive_decode_reencode_unchanged() -> None:
    for fixture in _FIXTURES:
        decoded = decode_binary_node(hex_to_bytes(fixture["hex"]))
        re_encoded = encode_binary_node(decoded)
        assert bytes_to_hex(re_encoded) == fixture["hex"], f"fixture: {fixture['name']}"
