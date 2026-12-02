"""WAP binary node decoder (byte-identical to ``src/transport/binary/decoder.ts``).

Text decoding replaces malformed sequences with U+FFFD, like ``TextDecoder``.
Decompression tries the gzip/zlib wrapper first, then raw inflate — mirroring
Node's ``unzip``-then-``inflateRaw`` fallback.
"""

from __future__ import annotations

import zlib

from zapy._protocol import defaults as _defaults
from zapy._transport.binary import constants as _c
from zapy._transport.binary.tokens import DICTIONARIES, SINGLE_BYTE_TOKENS
from zapy._transport.types import BinaryNode


class _ByteReader:
    def __init__(self, data: bytes | bytearray) -> None:
        self._data = bytes(data)
        self._offset = 0

    def read_uint8(self) -> int:
        self._ensure(1)
        value = self._data[self._offset]
        self._offset += 1
        return value

    def read_uint16(self) -> int:
        self._ensure(2)
        value = (self._data[self._offset] << 8) | self._data[self._offset + 1]
        self._offset += 2
        return value

    def read_uint32(self) -> int:
        self._ensure(4)
        value = (
            (self._data[self._offset] << 24)
            | (self._data[self._offset + 1] << 16)
            | (self._data[self._offset + 2] << 8)
            | self._data[self._offset + 3]
        )
        self._offset += 4
        return value

    def read_bytes(self, length: int) -> bytes:
        self._ensure(length)
        value = self._data[self._offset : self._offset + length]
        self._offset += length
        return value

    def remaining(self) -> int:
        return len(self._data) - self._offset

    def _ensure(self, length: int) -> None:
        if self._offset + length > len(self._data):
            raise ValueError("unexpected end of binary node payload")


def _packed_pair_table(alphabet: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(alphabet[(i >> 4) & 0x0F] + alphabet[i & 0x0F] for i in range(256))


_NIBBLE_PAIRS = _packed_pair_table(_c.NIBBLE_ALPHABET)
_HEX_PAIRS = _packed_pair_table(_c.HEX_ALPHABET)


def _parse_packed(reader: _ByteReader, pairs: tuple[str, ...]) -> str:
    length_byte = reader.read_uint8()
    odd = (length_byte & 0x80) != 0
    byte_count = length_byte & 0x7F
    out_length = byte_count * 2 - (1 if odd else 0)
    if out_length < 0:
        raise ValueError(f"invalid packed length byte 0x{length_byte:x}")
    out = "".join(pairs[reader.read_uint8()] for _ in range(byte_count))
    return out[:out_length] if odd else out


def _read_binary(reader: _ByteReader, token: int) -> bytes:
    if token == _c.BINARY_8:
        return reader.read_bytes(reader.read_uint8())
    if token == _c.BINARY_20:
        length = (
            ((reader.read_uint8() & 0x0F) << 16)
            | (reader.read_uint8() << 8)
            | reader.read_uint8()
        )
        return reader.read_bytes(length)
    if token == _c.BINARY_32:
        return reader.read_bytes(reader.read_uint32())
    raise ValueError(f"invalid binary token {token}")


def _decode_token_string(token: int, reader: _ByteReader) -> str:
    if 0 < token <= len(SINGLE_BYTE_TOKENS):
        return SINGLE_BYTE_TOKENS[token - 1]
    if _c.DICTIONARY_0 <= token <= _c.DICTIONARY_3:
        dictionary_index = token - _c.DICTIONARY_0
        index = reader.read_uint8()
        dictionary = DICTIONARIES[dictionary_index]
        if index >= len(dictionary):
            raise ValueError(f"invalid dictionary token {dictionary_index}:{index}")
        return dictionary[index]
    if token == _c.NIBBLE_8:
        return _parse_packed(reader, _NIBBLE_PAIRS)
    if token == _c.HEX_8:
        return _parse_packed(reader, _HEX_PAIRS)
    if token in (_c.BINARY_8, _c.BINARY_20, _c.BINARY_32):
        return _read_binary(reader, token).decode("utf-8", errors="replace")
    raise ValueError(f"unsupported string token {token}")


def _decode_jid_pair(reader: _ByteReader) -> str:
    user_token = reader.read_uint8()
    if user_token == _c.LIST_EMPTY:
        user = ""
    else:
        user = _decode_token_string(user_token, reader)
    server = _decode_token_string(reader.read_uint8(), reader)
    if not user:
        return server
    return f"{user}@{server}"


def _decode_jid_u(reader: _ByteReader) -> str:
    domain_type = reader.read_uint8()
    device = reader.read_uint8()
    user = _decode_token_string(reader.read_uint8(), reader)
    domain = _defaults.HOST_DOMAIN
    if domain_type == _c.JID_U_DOMAIN_TYPE_LID:
        domain = _defaults.LID_SERVER
    elif domain_type == _c.JID_U_DOMAIN_TYPE_HOSTED_LID:
        domain = _defaults.HOSTED_LID_SERVER
    elif (
        domain_type & _c.JID_U_DOMAIN_TYPE_HOSTED_MASK
    ) != 0 and (domain_type & _c.JID_U_DOMAIN_TYPE_LID_MASK) == 0:
        domain = _defaults.HOSTED_SERVER
    if device > 0:
        return f"{user}:{device}@{domain}"
    return f"{user}@{domain}"


def _decode_jid_interop(reader: _ByteReader) -> str:
    user = _decode_token_string(reader.read_uint8(), reader)
    device = reader.read_uint16()
    integrator = reader.read_uint16()
    _decode_token_string(reader.read_uint8(), reader)
    return f"{integrator}-{user}:{device}@interop"


def _decode_jid_fb(reader: _ByteReader) -> str:
    user = _decode_token_string(reader.read_uint8(), reader)
    device = reader.read_uint16()
    _decode_token_string(reader.read_uint8(), reader)
    return f"{user}:{device}@msgr"


def _decode_value(
    reader: _ByteReader, token: int, for_attr: bool
) -> str | bytes | None:
    if token == _c.LIST_EMPTY:
        return None
    if token == _c.JID_PAIR:
        return _decode_jid_pair(reader)
    if token == _c.JID_U:
        return _decode_jid_u(reader)
    if token == _c.JID_INTEROP:
        return _decode_jid_interop(reader)
    if token == _c.JID_FB:
        return _decode_jid_fb(reader)
    if token in (_c.BINARY_8, _c.BINARY_20, _c.BINARY_32):
        binary = _read_binary(reader, token)
        return binary.decode("utf-8", errors="replace") if for_attr else binary
    return _decode_token_string(token, reader)


def _decode_node_internal(reader: _ByteReader) -> BinaryNode:
    list_type = reader.read_uint8()
    if list_type == _c.LIST_8:
        list_size = reader.read_uint8()
    elif list_type == _c.LIST_16:
        list_size = reader.read_uint16()
    else:
        raise ValueError(f"invalid node list type {list_type}")
    if list_size == 0:
        raise ValueError("invalid binary node: empty list")

    tag_value = _decode_value(reader, reader.read_uint8(), True)
    if not isinstance(tag_value, str) or not tag_value:
        raise ValueError("invalid binary node tag")

    attrs: dict[str, str] = {}
    remaining = list_size - 1
    while remaining > 1:
        key = _decode_value(reader, reader.read_uint8(), True)
        value = _decode_value(reader, reader.read_uint8(), True)
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError("invalid binary node attribute entry")
        attrs[key] = value
        remaining -= 2

    content: bytes | list[BinaryNode] | None = None
    if remaining == 1:
        content_token = reader.read_uint8()
        if content_token == _c.LIST_EMPTY:
            content = None
        elif content_token in (_c.LIST_8, _c.LIST_16):
            if content_token == _c.LIST_8:
                child_count = reader.read_uint8()
            else:
                child_count = reader.read_uint16()
            content = [_decode_node_internal(reader) for _ in range(child_count)]
        else:
            value = _decode_value(reader, content_token, False)
            if value is None:
                content = None
            elif isinstance(value, str):
                content = value.encode("utf-8")
            else:
                content = value

    if content is None:
        return BinaryNode(tag=tag_value, attrs=attrs)
    return BinaryNode(tag=tag_value, attrs=attrs, content=content)


def decode_binary_node(data: bytes | bytearray) -> BinaryNode:
    """Decode raw WhatsApp binary node bytes into a node tree."""
    return _decode_node_internal(_ByteReader(data))


def _inflate_compressed_stanza(data: bytes) -> bytes:
    if not data:
        return b""
    try:
        decompressor = zlib.decompressobj(47)
        out = decompressor.decompress(data) + decompressor.flush()
        if decompressor.eof and not decompressor.unused_data:
            return out
        raise ValueError("trailing data after compressed stanza")
    except Exception as first_error:
        try:
            return zlib.decompress(data, -15)
        except Exception as raw_error:
            detail = str(raw_error) or str(first_error)
            raise ValueError(
                f"failed to inflate compressed stanza: {detail}"
            ) from raw_error


def decode_binary_node_stanza(stanza: bytes | bytearray) -> BinaryNode:
    """Decode a framed stanza: 1-byte flag, optional inflate, then the node."""
    reader = _ByteReader(stanza)
    flag = reader.read_uint8()
    if flag == _c.STREAM_END and reader.remaining() == 0:
        raise ValueError("stream end stanza is not a binary node")
    node_bytes = reader.read_bytes(reader.remaining())
    if flag & 0x02:
        node_bytes = _inflate_compressed_stanza(node_bytes)
    return decode_binary_node(node_bytes)
