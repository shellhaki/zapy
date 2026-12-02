"""On-disk replay-payload codec (mirrors ``src/retry/codec.ts``)."""

from __future__ import annotations

from zapy._retry.types import (
    WaRetryEncryptedReplayPayload,
    WaRetryOpaqueNodeReplayPayload,
    WaRetryPlaintextReplayPayload,
    WaRetryReplayPayload,
)

_RETRY_PAYLOAD_CODEC_MAGIC = 0x5A
_RETRY_PAYLOAD_CODEC_VERSION = 1
_MODE_PLAINTEXT = 1
_MODE_ENCRYPTED = 2
_MODE_OPAQUE_NODE = 3
_ENC_TYPES = {"msg": 1, "pkmsg": 2, "skmsg": 3}
_ENC_TYPES_REVERSE = {1: "msg", 2: "pkmsg", 3: "skmsg"}


def _push_uint16(chunks: list[bytes], value: int, field: str) -> None:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 0
        or value > 0xFFFF
    ):
        raise ValueError(f"invalid retry replay payload {field} length")
    chunks.append(bytes([(value >> 8) & 0xFF, value & 0xFF]))


def _push_uint32(chunks: list[bytes], value: int, field: str) -> None:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 0
        or value > 0xFFFFFFFF
    ):
        raise ValueError(f"invalid retry replay payload {field} length")
    chunks.append(
        bytes(
            [
                (value >> 24) & 0xFF,
                (value >> 16) & 0xFF,
                (value >> 8) & 0xFF,
                value & 0xFF,
            ]
        )
    )


def _push_string_field(chunks: list[bytes], value: str, field: str) -> None:
    encoded = value.encode("utf-8")
    _push_uint16(chunks, len(encoded), field)
    chunks.append(encoded)


def _push_bytes_field(chunks: list[bytes], value: bytes, field: str) -> None:
    _push_uint32(chunks, len(value), field)
    chunks.append(bytes(value))


def _read_uint8(raw: bytes, offset: int, field: str) -> tuple[int, int]:
    if offset >= len(raw):
        raise ValueError(f"invalid retry replay payload field: {field}")
    return raw[offset], offset + 1


def _read_uint16(raw: bytes, offset: int, field: str) -> tuple[int, int]:
    if offset + 2 > len(raw):
        raise ValueError(f"invalid retry replay payload field: {field}")
    return (raw[offset] << 8) | raw[offset + 1], offset + 2


def _read_uint32(raw: bytes, offset: int, field: str) -> tuple[int, int]:
    if offset + 4 > len(raw):
        raise ValueError(f"invalid retry replay payload field: {field}")
    return (
        (
            (raw[offset] << 24)
            | (raw[offset + 1] << 16)
            | (raw[offset + 2] << 8)
            | raw[offset + 3]
        )
        & 0xFFFFFFFF,
        offset + 4,
    )


def _read_string(raw: bytes, offset: int, field: str) -> tuple[str, int]:
    byte_length, offset = _read_uint16(raw, offset, f"{field}.length")
    end = offset + byte_length
    if end > len(raw):
        raise ValueError(f"invalid retry replay payload field: {field}")
    return raw[offset:end].decode("utf-8"), end


def _read_bytes(raw: bytes, offset: int, field: str) -> tuple[bytes, int]:
    byte_length, offset = _read_uint32(raw, offset, f"{field}.length")
    end = offset + byte_length
    if end > len(raw):
        raise ValueError(f"invalid retry replay payload field: {field}")
    return raw[offset:end], end


def _decode_encrypted_type(value: int) -> str:
    result = _ENC_TYPES_REVERSE.get(value)
    if result is None:
        raise ValueError(f"invalid retry encrypted encType code: {value}")
    return result


def encode_retry_replay_payload(payload: WaRetryReplayPayload) -> bytes:
    """Encode a replay payload into the on-disk codec format."""
    chunks: list[bytes] = []
    if isinstance(payload, WaRetryPlaintextReplayPayload):
        chunks.append(
            bytes(
                [
                    _RETRY_PAYLOAD_CODEC_MAGIC,
                    _RETRY_PAYLOAD_CODEC_VERSION,
                    _MODE_PLAINTEXT,
                ]
            )
        )
        _push_string_field(chunks, payload.to, "to")
        _push_string_field(chunks, payload.type, "type")
        _push_bytes_field(chunks, payload.plaintext, "plaintext")
        return b"".join(chunks)
    if isinstance(payload, WaRetryEncryptedReplayPayload):
        chunks.append(
            bytes(
                [
                    _RETRY_PAYLOAD_CODEC_MAGIC,
                    _RETRY_PAYLOAD_CODEC_VERSION,
                    _MODE_ENCRYPTED,
                ]
            )
        )
        _push_string_field(chunks, payload.to, "to")
        _push_string_field(chunks, payload.type, "type")
        has_participant = payload.participant is not None
        chunks.append(
            bytes([_ENC_TYPES[payload.enc_type], 1 if has_participant else 0])
        )
        if has_participant:
            assert payload.participant is not None
            _push_string_field(chunks, payload.participant, "participant")
        _push_bytes_field(chunks, payload.ciphertext, "ciphertext")
        return b"".join(chunks)
    chunks.append(
        bytes(
            [
                _RETRY_PAYLOAD_CODEC_MAGIC,
                _RETRY_PAYLOAD_CODEC_VERSION,
                _MODE_OPAQUE_NODE,
            ]
        )
    )
    _push_bytes_field(chunks, bytes(payload.node), "node")
    return b"".join(chunks)


def decode_retry_replay_payload(raw: bytes | bytearray) -> WaRetryReplayPayload:
    """Inverse of :func:`encode_retry_replay_payload`."""
    data = bytes(raw)
    if len(data) < 3:
        raise ValueError("invalid retry replay payload: unsupported codec version")
    magic, offset = _read_uint8(data, 0, "magic")
    version, offset = _read_uint8(data, offset, "version")
    mode, offset = _read_uint8(data, offset, "mode")
    if magic != _RETRY_PAYLOAD_CODEC_MAGIC or version != _RETRY_PAYLOAD_CODEC_VERSION:
        raise ValueError("invalid retry replay payload: unsupported codec version")
    if mode == _MODE_PLAINTEXT:
        to, offset = _read_string(data, offset, "to")
        type_, offset = _read_string(data, offset, "type")
        plaintext, offset = _read_bytes(data, offset, "plaintext")
        if offset != len(data):
            raise ValueError("invalid retry replay payload: trailing data")
        return WaRetryPlaintextReplayPayload(
            mode="plaintext", to=to, type=type_, plaintext=plaintext
        )
    if mode == _MODE_ENCRYPTED:
        to, offset = _read_string(data, offset, "to")
        type_, offset = _read_string(data, offset, "type")
        enc_type_code, offset = _read_uint8(data, offset, "encType")
        has_participant, offset = _read_uint8(data, offset, "hasParticipant")
        if has_participant not in (0, 1):
            raise ValueError("invalid retry replay payload field: hasParticipant")
        participant: str | None = None
        if has_participant == 1:
            participant, offset = _read_string(data, offset, "participant")
        ciphertext, offset = _read_bytes(data, offset, "ciphertext")
        if offset != len(data):
            raise ValueError("invalid retry replay payload: trailing data")
        return WaRetryEncryptedReplayPayload(
            mode="encrypted",
            to=to,
            type=type_,
            enc_type=_decode_encrypted_type(enc_type_code),
            ciphertext=ciphertext,
            participant=participant,
        )
    if mode == _MODE_OPAQUE_NODE:
        node, offset = _read_bytes(data, offset, "node")
        if offset != len(data):
            raise ValueError("invalid retry replay payload: trailing data")
        return WaRetryOpaqueNodeReplayPayload(mode="opaque_node", node=node)
    raise ValueError(f"invalid retry replay payload mode: {mode}")
