"""WAP binary node encoder (byte-identical to ``src/transport/binary/encoder.ts``).

String classification uses UTF-16 code units (``len``/``charCodeAt`` in TS),
so astral characters count as two units here too. UTF-8 encoding replaces
lone surrogates with U+FFFD, exactly like ``TextEncoder``.
"""

from __future__ import annotations

from zapy._protocol import defaults as _defaults
from zapy._transport.binary import constants as _c
from zapy._transport.types import BinaryNode

_PACKED_NONE = 0
_PACKED_NIBBLE = 1
_PACKED_HEX = 2


class _ByteWriter:
    def __init__(self) -> None:
        self._buffer = bytearray()

    def write_uint8(self, value: int) -> None:
        self._buffer.append(value & 0xFF)

    def write_uint16(self, value: int) -> None:
        self._buffer.append((value >> 8) & 0xFF)
        self._buffer.append(value & 0xFF)

    def write_uint32(self, value: int) -> None:
        self._buffer.append((value >> 24) & 0xFF)
        self._buffer.append((value >> 16) & 0xFF)
        self._buffer.append((value >> 8) & 0xFF)
        self._buffer.append(value & 0xFF)

    def write_bytes(self, value: bytes | bytearray) -> None:
        self._buffer.extend(value)

    def reserve_uint8(self) -> int:
        at = len(self._buffer)
        self._buffer.append(0)
        return at

    def patch_uint8(self, at: int, value: int) -> None:
        self._buffer[at] = value & 0xFF

    def write_utf8(self, value: str) -> int:
        encoded = _encode_utf8(value)
        self._buffer.extend(encoded)
        return len(encoded)

    def to_bytes(self) -> bytes:
        return bytes(self._buffer)


def _encode_utf8(value: str) -> bytes:
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        return "".join(
            "\ufffd" if 0xD800 <= ord(char) <= 0xDFFF else char for char in value
        ).encode("utf-8")


def _utf16_units(value: str) -> bytes:
    return value.encode("utf-16-le")


def _classify_packed_string(units: bytes) -> int:
    count = len(units) // 2
    if count == 0 or count >= 128:
        return _PACKED_NONE
    nibble_ok = True
    hex_ok = True
    for i in range(count):
        code = units[2 * i] | (units[2 * i + 1] << 8)
        if 48 <= code <= 57:
            continue
        if code == 45 or code == 46:
            hex_ok = False
            if not nibble_ok:
                return _PACKED_NONE
            continue
        if 65 <= code <= 70:
            nibble_ok = False
            if not hex_ok:
                return _PACKED_NONE
            continue
        return _PACKED_NONE
    return _PACKED_NIBBLE if nibble_ok else _PACKED_HEX


def _to_nibble(units: bytes, index: int, packed_type: int) -> int:
    code = units[2 * index] | (units[2 * index + 1] << 8)
    if 48 <= code <= 57:
        return code - 48
    if packed_type == _c.NIBBLE_8:
        if code == 45:
            return 10
        if code == 46:
            return 11
    if packed_type == _c.HEX_8 and 65 <= code <= 70:
        return code - 55
    raise ValueError(f"cannot nibble encode char code {code}")


def _write_packed_string(units: bytes, packed_type: int, writer: _ByteWriter) -> None:
    count = len(units) // 2
    odd = count % 2 == 1
    writer.write_uint8(packed_type)
    length = (count + 1) // 2
    if odd:
        length |= 0x80
    writer.write_uint8(length)
    for i in range(0, count, 2):
        high = _to_nibble(units, i, packed_type)
        low = 0x0F
        if i + 1 < count:
            low = _to_nibble(units, i + 1, packed_type)
        writer.write_uint8((high << 4) | low)


def _write_binary_length(length: int, writer: _ByteWriter) -> None:
    if isinstance(length, bool) or not isinstance(length, int) or length < 0:
        raise ValueError(f"invalid binary length {length}")
    if length < 256:
        writer.write_uint8(_c.BINARY_8)
        writer.write_uint8(length)
        return
    if length < 1 << 20:
        writer.write_uint8(_c.BINARY_20)
        writer.write_uint8((length >> 16) & 0xFF)
        writer.write_uint8((length >> 8) & 0xFF)
        writer.write_uint8(length & 0xFF)
        return
    if not length < 0x100000000:
        raise ValueError(f"binary with length {length} is too big for WAP protocol")
    writer.write_uint8(_c.BINARY_32)
    writer.write_uint32(length)


def _write_utf8_with_length(value: str, writer: _ByteWriter) -> None:
    units = _utf16_units(value)
    if len(units) // 2 < 86:
        writer.write_uint8(_c.BINARY_8)
        at = writer.reserve_uint8()
        written = writer.write_utf8(value)
        writer.patch_uint8(at, written)
        return
    encoded = _encode_utf8(value)
    _write_binary_length(len(encoded), writer)
    writer.write_bytes(encoded)


def _write_string(value: str, writer: _ByteWriter) -> None:
    token = _c.MERGED_TOKEN_MAP.get(value)
    if token is not None:
        if token < _c.MERGED_TOKEN_DICTIONARY_FLAG:
            writer.write_uint8(token)
        else:
            writer.write_uint8(_c.DICTIONARY_0 + ((token >> 8) & 0xFF))
            writer.write_uint8(token & 0xFF)
        return
    units = _utf16_units(value)
    packed = _classify_packed_string(units)
    if packed == _PACKED_NIBBLE:
        _write_packed_string(units, _c.NIBBLE_8, writer)
        return
    if packed == _PACKED_HEX:
        _write_packed_string(units, _c.HEX_8, writer)
        return
    _write_utf8_with_length(value, writer)


def _match_known_server(value: str, start: int) -> str | None:
    length = len(value) - start
    for server in _c.KNOWN_JID_SERVERS:
        if len(server) == length and value.startswith(server, start):
            return server
    return None


def _try_write_jid(value: str, writer: _ByteWriter) -> bool:
    at_index = value.find("@")
    if at_index <= 0 or at_index == len(value) - 1:
        return False
    if value.find("@", at_index + 1) != -1:
        return False

    user_end = at_index
    device = 0
    colon_index = value.find(":")
    if colon_index != -1 and colon_index < at_index:
        if colon_index == at_index - 1:
            return False
        for i in range(colon_index + 1, at_index):
            digit = ord(value[i]) - 48
            if digit < 0 or digit > 9:
                return False
            device = device * 10 + digit
            if device > 255:
                return False
        user_end = colon_index

    server = _match_known_server(value, at_index + 1)
    if server is None:
        server = value[at_index + 1 :]

    domain_type = -1
    if server == _defaults.LID_SERVER:
        domain_type = _c.JID_U_DOMAIN_TYPE_LID
    elif server == _defaults.HOSTED_LID_SERVER:
        domain_type = _c.JID_U_DOMAIN_TYPE_HOSTED_LID
    elif server == _defaults.HOST_DOMAIN:
        domain_type = _c.JID_U_DOMAIN_TYPE_PN
    elif server == _defaults.HOSTED_SERVER:
        domain_type = _c.JID_U_DOMAIN_TYPE_HOSTED

    if domain_type != -1 and device != 0 and user_end > 0:
        writer.write_uint8(_c.JID_U)
        writer.write_uint8(domain_type)
        writer.write_uint8(device)
        _write_string(value[:user_end], writer)
        return True

    writer.write_uint8(_c.JID_PAIR)
    if user_end == 0:
        writer.write_uint8(_c.LIST_EMPTY)
    else:
        _write_string(value[:user_end], writer)
    _write_string(server, writer)
    return True


def _write_list_size(size: int, writer: _ByteWriter) -> None:
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise ValueError(f"invalid list size {size}")
    if size < 256:
        writer.write_uint8(_c.LIST_8)
        writer.write_uint8(size)
        return
    if not size < 1 << 16:
        raise ValueError(f"list with size {size} is too large for WAP protocol")
    writer.write_uint8(_c.LIST_16)
    writer.write_uint16(size)


def _write_node_internal(node: BinaryNode, writer: _ByteWriter) -> None:
    keys = list(node.attrs.keys())
    has_content = node.content is not None
    _write_list_size(1 + len(keys) * 2 + (1 if has_content else 0), writer)
    _write_string(node.tag, writer)
    for key in keys:
        _write_string(key, writer)
        if not _try_write_jid(node.attrs[key], writer):
            _write_string(node.attrs[key], writer)
    if not has_content:
        return
    content = node.content
    if isinstance(content, str):
        _write_utf8_with_length(content, writer)
        return
    if isinstance(content, (bytes, bytearray)):
        _write_binary_length(len(content), writer)
        writer.write_bytes(bytes(content))
        return
    if isinstance(content, list):
        _write_list_size(len(content), writer)
        for child in content:
            _write_node_internal(child, writer)
        return
    raise TypeError(f"unsupported node content type: {type(content).__name__}")


def encode_binary_node(node: BinaryNode) -> bytes:
    """Encode a node into its raw WhatsApp binary representation."""
    writer = _ByteWriter()
    _write_node_internal(node, writer)
    return writer.to_bytes()


def encode_binary_node_stanza(node: BinaryNode) -> bytes:
    """Encode a node as a transport stanza (prefixed with the ``0x00`` flag)."""
    writer = _ByteWriter()
    writer.write_uint8(0x00)
    _write_node_internal(node, writer)
    return writer.to_bytes()
