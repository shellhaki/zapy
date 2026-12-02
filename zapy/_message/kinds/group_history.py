"""Group-history bundle helpers (mirrors ``src/message/kinds/group-history.ts``).

Messages are plain ``dict`` trees (``MessageDict``); the zlib blob is the
upload form and the uncompressed protobuf bytes back it. The TS streaming
walk (``src/util/proto-stream.ts``) reads the inflated bytes incrementally;
here the input is gathered first and walked in memory, which is byte-identical
on the wire. Error strings match the oracle's. Handlers are synchronous, per
the package-wide sync convention.
"""

from __future__ import annotations

import zlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from zapy._message.context_info import proto_message_to_dict
from zapy._message.encode.content import MessageDict
from zapy._proto import WAProto_pb2

GROUP_HISTORY_FIELDS: dict[str, int] = {
    "MESSAGES": 1,
    "OUT_OF_WINDOW_PINNED_MESSAGES": 4,
}

_PROTO_WIRE_VARINT = 0
_PROTO_WIRE_FIXED64 = 1
_PROTO_WIRE_LEN = 2
_PROTO_WIRE_FIXED32 = 5

_PROTO_VARINT_MAX_BYTES = 10


@dataclass(frozen=True, slots=True)
class WaGroupHistoryBundleEncoding:
    """Zlib blob that gets uploaded, plus the uncompressed protobuf bytes."""

    compressed: bytes = b""
    encoded: bytes = b""


def encode_group_history_bundle(
    messages: Iterable[MessageDict],
    out_of_window_pinned_messages: Iterable[MessageDict] | None = None,
) -> WaGroupHistoryBundleEncoding:
    """Serialize shared messages into a zlib-compressed ``GroupHistory`` payload."""
    bundle = WAProto_pb2.GroupHistory()
    for item in messages:
        bundle.messages.add().CopyFrom(_web_message_info_from_dict(item))
    if out_of_window_pinned_messages is not None:
        pins = list(out_of_window_pinned_messages)
        for item in pins:
            bundle.outOfWindowPinnedMessages.add().CopyFrom(
                _web_message_info_from_dict(item)
            )
    encoded = bundle.SerializeToString()
    return WaGroupHistoryBundleEncoding(
        compressed=zlib.compress(encoded), encoded=encoded
    )


def _web_message_info_from_dict(item: MessageDict) -> WAProto_pb2.WebMessageInfo:
    record = WAProto_pb2.WebMessageInfo()
    key = item.get("key")
    if isinstance(key, dict):
        for name in ("remoteJid", "fromMe", "id", "participant"):
            if key.get(name) is not None:
                setattr(record.key, name, key[name])
    nested = item.get("message")
    if isinstance(nested, dict):
        _merge_message_dict(record.message, nested)
    timestamp = item.get("messageTimestamp")
    if timestamp is not None:
        record.messageTimestamp = int(timestamp)
    secret = item.get("messageSecret")
    if secret is not None:
        record.messageSecret = bytes(secret)
    return record


def _merge_message_dict(message: Any, data: MessageDict) -> None:
    for name, value in data.items():
        if isinstance(value, dict):
            getattr(message, name).CopyFrom(_message_from_dict(value))
        elif isinstance(value, list):
            target = getattr(message, name)
            if value and all(isinstance(item, dict) for item in value):
                for item in value:
                    target.add().CopyFrom(_message_from_dict(item))
            else:
                target.extend(value)
        elif value is not None:
            setattr(message, name, value)


def _message_from_dict(data: MessageDict) -> WAProto_pb2.Message:
    message = WAProto_pb2.Message()
    _merge_message_dict(message, data)
    return message


def decode_group_history_bundle(blob: bytes | bytearray) -> MessageDict:
    """Inflate and decode a downloaded group-history bundle blob into a dict."""
    try:
        inflated = zlib.decompress(bytes(blob), wbits=zlib.MAX_WBITS | 32)
    except zlib.error as error:
        raise ValueError(
            f"group history bundle is not valid zlib-compressed data: {error}"
        ) from error
    bundle = WAProto_pb2.GroupHistory()
    try:
        bundle.ParseFromString(inflated)
    except Exception as error:
        raise ValueError(
            f"group history bundle does not decode as GroupHistory: {error}"
        ) from error
    return proto_message_to_dict(bundle)


WaGroupHistoryMessageHandler = Callable[[MessageDict, bool], None]


def stream_group_history_bundle(
    inflated: bytes | bytearray | Iterable[bytes | bytearray],
    on_message: WaGroupHistoryMessageHandler,
    max_record_bytes: int | None = None,
) -> None:
    """Walk an inflated bundle and hand out one message dict at a time.

    ``GroupHistory`` carries its messages as top-level repeated fields, so no
    record needs descending into. Comment messages and associated-message
    lists are skipped, matching what the buffered consumer reads.
    """
    data = (
        bytes(inflated)
        if isinstance(inflated, (bytes, bytearray))
        else b"".join(bytes(c) for c in inflated)
    )
    limit = 32 * 1024 * 1024 if max_record_bytes is None else max_record_bytes
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        raise ValueError(f"invalid max field bytes limit: {max_record_bytes}")
    cursor = 0
    end = len(data)
    while cursor < end:
        tag, cursor = _read_varint(data, cursor, end)
        field_number = tag // 8
        wire_type = tag & 0x07
        if field_number < 1:
            raise ValueError(f"invalid protobuf field number {field_number}")
        if wire_type == _PROTO_WIRE_LEN:
            length, cursor = _read_varint(data, cursor, end)
            if length < 0:
                raise ValueError(
                    f"invalid protobuf length-delimited field length {length}"
                )
            if cursor + length > end:
                raise ValueError("unexpected end of protobuf stream")
            if field_number in (
                GROUP_HISTORY_FIELDS["MESSAGES"],
                GROUP_HISTORY_FIELDS["OUT_OF_WINDOW_PINNED_MESSAGES"],
            ):
                if length > limit:
                    message = (
                        f"protobuf field {field_number} of {length} bytes "
                        f"exceeds the {limit} byte limit"
                    )
                    raise ValueError(message)
                record = WAProto_pb2.WebMessageInfo()
                try:
                    record.ParseFromString(data[cursor : cursor + length])
                except Exception as error:
                    raise ValueError(
                        f"group history record does not decode: {error}"
                    ) from error
                on_message(
                    proto_message_to_dict(record),
                    field_number
                    == GROUP_HISTORY_FIELDS["OUT_OF_WINDOW_PINNED_MESSAGES"],
                )
            cursor += length
        elif wire_type == _PROTO_WIRE_VARINT:
            _, cursor = _read_varint(data, cursor, end)
        elif wire_type in (_PROTO_WIRE_FIXED64, _PROTO_WIRE_FIXED32):
            width = 8 if wire_type == _PROTO_WIRE_FIXED64 else 4
            if cursor + width > end:
                raise ValueError("unexpected end of protobuf stream")
            cursor += width
        else:
            raise ValueError(f"unsupported protobuf wire type {wire_type}")


def _read_varint(data: bytes, start: int, end: int) -> tuple[int, int]:
    value = 0
    factor = 1
    cursor = start
    while cursor < end and cursor - start < _PROTO_VARINT_MAX_BYTES:
        byte = data[cursor]
        value += (byte & 0x7F) * factor
        cursor += 1
        if (byte & 0x80) == 0:
            return value, cursor
        factor *= 128
    if cursor - start >= _PROTO_VARINT_MAX_BYTES:
        raise ValueError("varint exceeds the 10 byte protobuf limit")
    raise ValueError("unexpected end of protobuf stream")
