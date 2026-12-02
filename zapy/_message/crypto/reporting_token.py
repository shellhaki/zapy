"""Reporting-token artifacts (mirrors ``src/message/crypto/reporting-token.ts``)."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from zapy._crypto import hkdf, hmac_sha256_sign
from zapy._proto import WAProto_pb2
from zapy._transport.types import BinaryNode
from zapy._util.bytes import base64_to_bytes_checked, concat_bytes

WA_REPORTING_TOKEN_VERSION = 2

_WA_REPORTING_TOKEN_BYTES = 16
_WA_REPORTING_TOKEN_KEY_BYTES = 32
_WA_REPORTING_TOKEN_USE_CASE = "Report Token"
_WA_REPORTING_TOKEN_CONFIG_BASE64 = (
    "CgQIARIACjQIAxIwKgQIAhIAKgQIAxIAKgQICBIAKgQICxIAKhAIERIMKgQIFRIAKgQIFhIAKgQIGRIA"
    "CioIBBImCAIqBggBEgIIAioGCBASAggCKhIIERIOCAIqBAgVEgAqBAgWEgAKOggFEjYIAioGCAMSAggC"
    "KgYIBBICCAIqBggFEgIIAioGCBASAggCKhIIERIOCAIqBAgVEgAqBAgWEgAKIggGEh4qBAgBEgAqEAgR"
    "EgwqBAgVEgAqBAgWEgAqBAgeEgAKLggHEioqBAgCEgAqBAgHEgAqBAgKEgAqEAgREgwqBAgVEgAqBAgW"
    "EgAqBAgUEgAKLggIEioqBAgCEgAqBAgHEgAqBAgJEgAqEAgREgwqBAgVEgAqBAgWEgAqBAgVEgAKNAgJ"
    "EjAqBAgCEgAqBAgGEgAqBAgHEgAqBAgNEgAqEAgREgwqBAgVEgAqBAgWEgAqBAgUEgAKKAgMEiQIAioG"
    "CAESAggCKgYIAhICCAIqCAgOEgQIAiABKgYIDxICCAIKKggSEiYIAioGCAYSAggCKgYIEBICCAIqEggR"
    "Eg4IAioECBUSACoECBYSAAouCBoSKioECAQSACoECAUSACoECAgSACoECA0SACoQCBESDCoECBUSACoE"
    "CBYSAApCCBwSPggCKgYIARICCAIqBggCEgIIAioGCAQSAggCKgYIBRICCAIqBggGEgIIAioSCAcSDggC"
    "KgQIFRIAKgQIFhIACgwIJRIIKgYIARICIAEKUggxEk4IAioGCAISAggCKhYIAxISCAIqBggBEgIIAioG"
    "CAISAggCKhIIBRIOCAIqBAgVEgAqBAgWEgAqFggIEhIIAioGCAESAggCKgYIAhICCAIKDAg1EggqBggB"
    "EgIgAQoOCDcSCggCKgYIARICIAEKDgg6EgoIAioGCAESAiABCg4IOxIKCAIqBggBEgIgAQpSCDwSTggC"
    "KgYIAhICCAIqFggDEhIIAioGCAESAggCKgYIAhICCAIqEggFEg4IAioECBUSACoECBYSACoWCAgSEggC"
    "KgYIARICCAIqBggCEgIIAgpSCEASTggCKgYIAhICCAIqFggDEhIIAioGCAESAggCKgYIAhICCAIqEggF"
    "Eg4IAioECBUSACoECBYSACoWCAgSEggCKgYIARICCAIqBggCEgIIAgo2CEISMggCKgQIAhIAKgQIBhIA"
    "KgQIBxIAKgQIDRIAKhAIERIMKgQIFRIAKgQIFhIAKgQIFBIACg4IShIKCAIqBggBEgIgAQoOCFcSCggC"
    "KgYIARICIAEKMghYEi4IAioGCAESAggCKg4IAhIKCAIqBggBEgIIAioSCAMSDggCKgQIFRIAKgQIFhIA"
    "Cg4IXBIKCAIqBggBEgIgAQoOCF0SCggCKgYIARICIAEKDgheEgoIAioGCAESAiAB"
)
_WA_REPORTING_TOKEN_CONFIG_BYTES = base64_to_bytes_checked(
    _WA_REPORTING_TOKEN_CONFIG_BASE64, "reporting_token.config"
)

_WIRE_VARINT = 0
_WIRE_FIXED64 = 1
_WIRE_LEN = 2
_WIRE_START_GROUP = 3
_WIRE_END_GROUP = 4
_WIRE_FIXED32 = 5

_PROTO_VARINT_MAX_BYTES = 10
_PROTO_GROUP_MAX_DEPTH = 64
_MAX_SAFE_INTEGER_VALUE = 2**53 - 1


@dataclass(frozen=True, slots=True)
class BuildReportingTokenArtifactsResult:
    """Reporting-token node plus the key, token, and content bytes."""

    node: BinaryNode
    version: int
    reporting_token: bytes
    reporting_token_content: bytes
    reporting_token_key: bytes


@dataclass(frozen=True, slots=True)
class _ReportingFieldSpec:
    min_version: int
    max_version: int | None
    is_message: bool
    subfields: dict[int, _ReportingFieldSpec] | None


@dataclass(frozen=True, slots=True)
class _ReportingField:
    field_number: int
    is_message: bool
    subfields: dict[int, _ReportingField] | None


@dataclass(frozen=True, slots=True)
class _ProtoScanField:
    field_number: int
    wire_type: int
    header_start: int
    varint_value: int
    value_start: int
    value_end: int


@dataclass
class _ReportingTokenConfig:
    fields: dict[int, _ReportingField] = field(default_factory=dict)


@dataclass
class _ReportingTokenConfigSpec:
    fields: dict[int, _ReportingFieldSpec] = field(default_factory=dict)


_reporting_token_config_spec: _ReportingTokenConfigSpec | None = None
_reporting_token_config_cache: dict[int, _ReportingTokenConfig] = {}


def build_reporting_token_artifacts(
    *,
    message: WAProto_pb2.Message,
    stanza_id: str,
    sender_user_jid: str,
    remote_jid: str,
    message_bytes: bytes | bytearray | None = None,
    version: int = WA_REPORTING_TOKEN_VERSION,
) -> BuildReportingTokenArtifactsResult | None:
    """Build the ``reporting`` node and token bytes for an outbound message.

    Returns ``None`` when the message type is not reporting-token compatible,
    when no message secret is present, or when the versioned content extracts
    to zero bytes.

    # DEVIATION: synchronous; the TS version is ``async`` only because its
    ``hkdf``/``hmac`` helpers are.
    """
    trimmed_stanza_id = stanza_id.strip()
    if not trimmed_stanza_id or not _is_message_reporting_token_compatible(message):
        return None
    if not message.HasField("messageContextInfo"):
        return None
    message_secret = bytes(message.messageContextInfo.messageSecret)
    if len(message_secret) == 0:
        return None

    encoded = (
        bytes(message_bytes)
        if message_bytes is not None
        else message.SerializeToString()
    )
    reporting_token_content = _compute_reporting_token_content(encoded, version)
    if len(reporting_token_content) == 0:
        return None

    secret_info = (
        trimmed_stanza_id + sender_user_jid + remote_jid + _WA_REPORTING_TOKEN_USE_CASE
    ).encode("utf-8")
    reporting_token_key = hkdf(
        message_secret, None, secret_info, _WA_REPORTING_TOKEN_KEY_BYTES
    )
    reporting_token = hmac_sha256_sign(reporting_token_key, reporting_token_content)[
        :_WA_REPORTING_TOKEN_BYTES
    ]
    return BuildReportingTokenArtifactsResult(
        node=BinaryNode(
            tag="reporting",
            attrs={},
            content=[
                BinaryNode(
                    tag="reporting_token",
                    attrs={"v": str(version)},
                    content=reporting_token,
                )
            ],
        ),
        version=version,
        reporting_token=reporting_token,
        reporting_token_content=reporting_token_content,
        reporting_token_key=reporting_token_key,
    )


def _is_message_reporting_token_compatible(
    message: WAProto_pb2.Message,
) -> bool:
    return not (
        message.HasField("reactionMessage")
        or message.HasField("encReactionMessage")
        or message.HasField("encEventResponseMessage")
        or message.HasField("pollUpdateMessage")
    )


def _compute_reporting_token_content(message_bytes: bytes, version: int) -> bytes:
    config = _get_reporting_token_config(version)
    extracted_parts: list[bytes] = []
    total_size = 0
    for _field_number, part in _extract_protobuf_field_parts(
        message_bytes, 0, len(message_bytes), config.fields, config.fields
    ):
        extracted_parts.append(part)
        total_size += len(part)
    if total_size == 0:
        return b""
    return concat_bytes(extracted_parts)


def _get_reporting_token_config(version: int) -> _ReportingTokenConfig:
    cached = _reporting_token_config_cache.get(version)
    if cached is not None:
        return cached
    spec = _get_reporting_token_config_spec()
    selected: dict[int, _ReportingField] = {}
    for field_number, field_spec in spec.fields.items():
        selected_field = _select_field_for_version(version, field_number, field_spec)
        if selected_field is not None:
            selected[field_number] = selected_field
    config = _ReportingTokenConfig(fields=selected)
    _reporting_token_config_cache[version] = config
    return config


def _get_reporting_token_config_spec() -> _ReportingTokenConfigSpec:
    global _reporting_token_config_spec
    if _reporting_token_config_spec is None:
        _reporting_token_config_spec = _parse_reporting_token_config_spec(
            _WA_REPORTING_TOKEN_CONFIG_BYTES
        )
    return _reporting_token_config_spec


def _parse_reporting_token_config_spec(
    config_bytes: bytes,
) -> _ReportingTokenConfigSpec:
    spec = _ReportingTokenConfigSpec()
    for scanned in _scan_proto_fields(config_bytes, 0, len(config_bytes)):
        if scanned.field_number == 1 and scanned.wire_type == _WIRE_LEN:
            entry = _parse_reporting_token_config_map_entry(
                config_bytes, scanned.value_start, scanned.value_end
            )
            if entry is not None:
                key, value = entry
                spec.fields[key] = value
    return spec


def _parse_reporting_token_config_map_entry(
    config_bytes: bytes, start: int, end: int
) -> tuple[int, _ReportingFieldSpec] | None:
    key: int | None = None
    value: _ReportingFieldSpec | None = None
    for scanned in _scan_proto_fields(config_bytes, start, end):
        if scanned.field_number == 1 and scanned.wire_type == _WIRE_VARINT:
            key = scanned.varint_value
        elif scanned.field_number == 2 and scanned.wire_type == _WIRE_LEN:
            value = _parse_reporting_token_field_spec(
                config_bytes, scanned.value_start, scanned.value_end
            )
    if key is None or value is None:
        return None
    return (key, value)


def _parse_reporting_token_field_spec(
    config_bytes: bytes, start: int, end: int
) -> _ReportingFieldSpec:
    min_version = 1
    max_version: int | None = None
    is_message = False
    subfields: dict[int, _ReportingFieldSpec] = {}
    for scanned in _scan_proto_fields(config_bytes, start, end):
        if scanned.wire_type == _WIRE_VARINT:
            if scanned.field_number == 1:
                min_version = scanned.varint_value
            elif scanned.field_number == 2:
                max_version = scanned.varint_value
            elif scanned.field_number == 4:
                is_message = scanned.varint_value != 0
        elif scanned.field_number == 5 and scanned.wire_type == _WIRE_LEN:
            entry = _parse_reporting_token_config_map_entry(
                config_bytes, scanned.value_start, scanned.value_end
            )
            if entry is not None:
                sub_key, sub_value = entry
                subfields[sub_key] = sub_value
    return _ReportingFieldSpec(
        min_version=min_version,
        max_version=max_version,
        is_message=is_message,
        subfields=subfields if subfields else None,
    )


def _select_field_for_version(
    version: int, field_number: int, field_spec: _ReportingFieldSpec
) -> _ReportingField | None:
    if version < field_spec.min_version:
        return None
    if field_spec.max_version is not None and version > field_spec.max_version:
        return None
    if not field_spec.subfields:
        return _ReportingField(
            field_number=field_number,
            is_message=field_spec.is_message,
            subfields=None,
        )
    selected: dict[int, _ReportingField] = {}
    for sub_number, sub_spec in field_spec.subfields.items():
        selected_field = _select_field_for_version(version, sub_number, sub_spec)
        if selected_field is not None:
            selected[sub_number] = selected_field
    return _ReportingField(
        field_number=field_number,
        is_message=field_spec.is_message,
        subfields=selected,
    )


def _extract_protobuf_field_parts(
    message_bytes: bytes,
    start: int,
    end: int,
    config_fields: dict[int, _ReportingField],
    root_fields: dict[int, _ReportingField],
) -> list[tuple[int, bytes]]:
    """Extract configured field slices, sorted by field number.

    Mirrors the TS: leaf fields contribute their raw wire slice; message
    fields rebuild ``tag + length + nested`` from the extracted children.
    """
    parts: list[tuple[int, bytes]] = []
    total_size = 0
    for scanned in _scan_proto_fields(message_bytes, start, end):
        configured = config_fields.get(scanned.field_number)
        if configured is None:
            continue
        if not configured.is_message and not configured.subfields:
            field_bytes = message_bytes[scanned.header_start : scanned.value_end]
            parts.append((scanned.field_number, field_bytes))
            total_size += len(field_bytes)
            continue
        if scanned.wire_type != _WIRE_LEN:
            continue
        nested_config = root_fields if configured.is_message else configured.subfields
        if not nested_config:
            continue
        nested_parts = _extract_protobuf_field_parts(
            message_bytes,
            scanned.value_start,
            scanned.value_end,
            nested_config,
            root_fields,
        )
        nested_total = sum(len(part) for _, part in nested_parts)
        if not nested_parts or nested_total == 0:
            continue
        tag_bytes = _encode_varint(scanned.field_number * 8 + scanned.wire_type)
        length_bytes = _encode_varint(nested_total)
        rebuilt = tag_bytes + length_bytes + b"".join(part for _, part in nested_parts)
        parts.append((scanned.field_number, rebuilt))
        total_size += len(rebuilt)
    parts.sort(key=lambda item: item[0])
    return parts


def _encode_varint(value: int) -> bytes:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"invalid varint value: {value}")
    if value > _MAX_SAFE_INTEGER_VALUE:
        raise ValueError(f"invalid varint value: {value}")
    out = bytearray(10)
    length = 0
    current = value
    while current >= 128:
        out[length] = (current % 128) + 128
        length += 1
        current //= 128
    out[length] = current
    length += 1
    return bytes(out[:length])


def _read_proto_varint(data: bytes, start: int, end: int) -> tuple[int, int]:
    cursor = start
    value = 0
    factor = 1
    while cursor < end:
        byte = data[cursor]
        value += (byte & 0x7F) * factor
        if value > _MAX_SAFE_INTEGER_VALUE:
            raise ValueError("varint exceeds safe integer range")
        cursor += 1
        if (byte & 0x80) == 0:
            return (value, cursor)
        factor *= 128
        if factor > 2**56:
            raise ValueError("varint exceeds supported range")
    raise ValueError("unexpected end of buffer while reading varint")


def _walk_varint(data: bytes, start: int, end: int) -> tuple[int, int]:
    cursor = start
    value = 0
    factor = 1
    while cursor < end and cursor - start < _PROTO_VARINT_MAX_BYTES:
        byte = data[cursor]
        value += (byte & 0x7F) * factor
        cursor += 1
        if (byte & 0x80) == 0:
            return (value, cursor)
        factor *= 128
    if cursor - start >= _PROTO_VARINT_MAX_BYTES:
        raise ValueError("varint exceeds the 10 byte protobuf limit")
    raise ValueError("unexpected end of buffer while reading varint")


def _skip_group(data: bytes, start: int, end: int, depth: int = 0) -> int:
    if depth >= _PROTO_GROUP_MAX_DEPTH:
        raise ValueError("protobuf group nesting exceeds supported depth")
    cursor = start
    while cursor < end:
        tag_value, cursor = _read_proto_varint(data, cursor, end)
        wire_type = tag_value & 0x07
        if wire_type == _WIRE_END_GROUP:
            return cursor
        if wire_type == _WIRE_VARINT:
            _, cursor = _walk_varint(data, cursor, end)
        elif wire_type == _WIRE_FIXED64:
            cursor += 8
        elif wire_type == _WIRE_LEN:
            length, cursor = _read_proto_varint(data, cursor, end)
            cursor += length
        elif wire_type == _WIRE_START_GROUP:
            cursor = _skip_group(data, cursor, end, depth + 1)
        elif wire_type == _WIRE_FIXED32:
            cursor += 4
        else:
            raise ValueError(f"unsupported protobuf wire type {wire_type}")
        if cursor > end:
            raise ValueError("invalid protobuf group field length")
    raise ValueError("unexpected end of buffer while skipping group")


def _scan_proto_fields(data: bytes, start: int, end: int) -> Iterator[_ProtoScanField]:
    """Yield the top-level fields of a protobuf-encoded region in wire order."""
    cursor = start
    while cursor < end:
        tag_value, tag_next = _read_proto_varint(data, cursor, end)
        field_number = tag_value // 8
        wire_type = tag_value & 0x07
        if field_number < 1:
            raise ValueError(f"invalid protobuf field number {field_number}")
        if wire_type == _WIRE_VARINT:
            varint_value, value_end = _walk_varint(data, tag_next, end)
            yield _ProtoScanField(
                field_number=field_number,
                wire_type=wire_type,
                header_start=cursor,
                varint_value=varint_value,
                value_start=tag_next,
                value_end=value_end,
            )
            cursor = value_end
            continue
        if wire_type == _WIRE_FIXED64:
            value_end = tag_next + 8
            if value_end > end:
                raise ValueError("invalid protobuf fixed64 field length")
            yield _ProtoScanField(
                field_number=field_number,
                wire_type=wire_type,
                header_start=cursor,
                varint_value=0,
                value_start=tag_next,
                value_end=value_end,
            )
            cursor = value_end
            continue
        if wire_type == _WIRE_LEN:
            length, length_next = _read_proto_varint(data, tag_next, end)
            value_end = length_next + length
            if value_end > end:
                raise ValueError("invalid protobuf length-delimited field length")
            yield _ProtoScanField(
                field_number=field_number,
                wire_type=wire_type,
                header_start=cursor,
                varint_value=0,
                value_start=length_next,
                value_end=value_end,
            )
            cursor = value_end
            continue
        if wire_type == _WIRE_FIXED32:
            value_end = tag_next + 4
            if value_end > end:
                raise ValueError("invalid protobuf fixed32 field length")
            yield _ProtoScanField(
                field_number=field_number,
                wire_type=wire_type,
                header_start=cursor,
                varint_value=0,
                value_start=tag_next,
                value_end=value_end,
            )
            cursor = value_end
            continue
        if wire_type == _WIRE_START_GROUP:
            cursor = _skip_group(data, tag_next, end)
            continue
        if wire_type == _WIRE_END_GROUP:
            raise ValueError("unmatched protobuf end-group field")
        raise ValueError(f"unsupported protobuf wire type {wire_type}")
