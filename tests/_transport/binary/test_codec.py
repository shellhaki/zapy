"""Port of ``src/transport/binary/__tests__/codec.test.ts``."""

from __future__ import annotations

import gzip

import pytest

from zapy._transport.binary import (
    decode_binary_node,
    decode_binary_node_stanza,
    encode_binary_node,
    encode_binary_node_stanza,
)
from zapy._transport.binary.constants import STREAM_END
from zapy._transport.types import BinaryNode


def test_round_trip_nested_node_with_binary_payload() -> None:
    source = BinaryNode(
        tag="iq",
        attrs={"id": "123", "type": "set", "xmlns": "w:test"},
        content=[
            BinaryNode(
                tag="sync",
                attrs={},
                content=[
                    BinaryNode(
                        tag="collection",
                        attrs={"name": "regular"},
                        content=bytes([1, 2, 3, 4]),
                    )
                ],
            )
        ],
    )

    decoded = decode_binary_node(encode_binary_node(source))

    assert decoded.tag == source.tag
    assert decoded.attrs["id"] == "123"
    assert isinstance(decoded.content, list)
    sync = decoded.content[0]
    assert isinstance(sync.content, list)
    collection = sync.content[0]
    assert collection.content == bytes([1, 2, 3, 4])


def test_stanza_codec_prepends_frame_byte_and_decodes_back() -> None:
    node = BinaryNode(tag="presence", attrs={"type": "available"})
    stanza = encode_binary_node_stanza(node)

    assert stanza[0] == 0
    decoded = decode_binary_node_stanza(stanza)
    assert decoded.tag == "presence"
    assert decoded.attrs["type"] == "available"


def test_stanza_codec_handles_compressed_payload() -> None:
    node = BinaryNode(
        tag="message",
        attrs={"id": "m1", "to": "123@s.whatsapp.net"},
        content=[BinaryNode(tag="body", attrs={}, content=bytes([9, 8, 7]))],
    )
    compressed = gzip.compress(encode_binary_node(node))
    stanza = bytes([0x02]) + compressed

    decoded = decode_binary_node_stanza(stanza)
    assert decoded.tag == "message"
    assert decoded.attrs["id"] == "m1"


def test_stanza_codec_rejects_stream_end_marker() -> None:
    with pytest.raises(ValueError, match="stream end stanza is not a binary node"):
        decode_binary_node_stanza(bytes([STREAM_END]))
