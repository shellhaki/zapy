"""Sender-key store serialization (mirrors ``src/signal/group/encoding.ts``)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from zapy._proto import WAProto_pb2
from zapy._signal.group import (
    SenderKeyDistributionRecord,
    SenderKeyRecord,
    SenderMessageKey,
    SignalAddress,
)

SenderKeyRow = Mapping[str, Any]
SenderKeyDistributionRow = Mapping[str, Any]


def encode_sender_key_record(record: SenderKeyRecord) -> bytes:
    """Serialize a record into the ``SenderKeyRecordStructure`` protobuf."""
    message_keys = [
        WAProto_pb2.SenderKeyStateStructure.SenderMessageKey(
            iteration=entry.iteration, seed=bytes(entry.seed)
        )
        for entry in record.unused_message_keys or ()
    ]
    signing_kwargs: dict[str, bytes] = {"public": bytes(record.signing_public_key)}
    if record.signing_private_key is not None:
        signing_kwargs["private"] = bytes(record.signing_private_key)
    state = WAProto_pb2.SenderKeyStateStructure(
        senderKeyId=record.key_id,
        senderChainKey=WAProto_pb2.SenderKeyStateStructure.SenderChainKey(
            iteration=record.iteration, seed=bytes(record.chain_key)
        ),
        senderSigningKey=WAProto_pb2.SenderKeyStateStructure.SenderSigningKey(
            **signing_kwargs
        ),
        senderMessageKeys=message_keys,
    )
    blob: bytes = WAProto_pb2.SenderKeyRecordStructure(
        senderKeyStates=[state]
    ).SerializeToString()
    return blob


def decode_sender_key_record(
    raw: bytes | bytearray | memoryview,
    group_id: str,
    sender: SignalAddress,
) -> SenderKeyRecord:
    """Decode a stored sender-key blob from its row key and bytes."""
    decoded = WAProto_pb2.SenderKeyRecordStructure.FromString(
        _as_bytes(raw, "sender_keys.record")
    )
    if len(decoded.senderKeyStates) == 0:
        raise ValueError("missing sender_keys.record.senderKeyStates[0]")
    parsed = _decode_sender_key_state(
        decoded.senderKeyStates[0], "sender_keys.record.senderKeyStates[0]"
    )
    return SenderKeyRecord(
        group_id=group_id,
        sender=sender,
        key_id=parsed["key_id"],
        iteration=parsed["iteration"],
        chain_key=parsed["chain_key"],
        signing_public_key=parsed["signing_public_key"],
        signing_private_key=parsed["signing_private_key"],
        unused_message_keys=parsed["unused_message_keys"],
    )


def decode_sender_key_distribution_row(
    row: SenderKeyDistributionRow,
) -> SenderKeyDistributionRecord:
    """Decode a sender-key-distribution SQL row."""
    return SenderKeyDistributionRecord(
        group_id=_as_string(row["group_id"], "sender_key_distribution.group_id"),
        sender=SignalAddress(
            user=_as_string(row["sender_user"], "sender_key_distribution.sender_user"),
            server=_as_string(
                row["sender_server"], "sender_key_distribution.sender_server"
            ),
            device=_as_number(
                row["sender_device"], "sender_key_distribution.sender_device"
            ),
        ),
        key_id=_as_number(row["key_id"], "sender_key_distribution.key_id"),
        timestamp_ms=_as_number(
            row["timestamp_ms"], "sender_key_distribution.timestamp_ms"
        ),
    )


def _decode_sender_key_state(state: Any, field: str) -> dict[str, Any]:
    if not state.HasField("senderChainKey"):
        raise ValueError(f"missing {field}.senderChainKey")
    if not state.HasField("senderSigningKey"):
        raise ValueError(f"missing {field}.senderSigningKey")
    unused: list[SenderMessageKey] = []
    for index, entry in enumerate(state.senderMessageKeys):
        unused.append(
            SenderMessageKey(
                iteration=_as_number(
                    entry.iteration if entry.HasField("iteration") else None,
                    f"{field}.senderMessageKeys[{index}].iteration",
                ),
                seed=_as_bytes(
                    bytes(entry.seed) if entry.HasField("seed") else None,
                    f"{field}.senderMessageKeys[{index}].seed",
                ),
            )
        )
    private: bytes | None = None
    if state.senderSigningKey.HasField("private"):
        private = _as_bytes(
            bytes(state.senderSigningKey.private), f"{field}.senderSigningKey.private"
        )
    return {
        "key_id": _as_number(
            state.senderKeyId if state.HasField("senderKeyId") else None,
            f"{field}.senderKeyId",
        ),
        "iteration": _as_number(
            state.senderChainKey.iteration
            if state.senderChainKey.HasField("iteration")
            else None,
            f"{field}.senderChainKey.iteration",
        ),
        "chain_key": _as_bytes(
            bytes(state.senderChainKey.seed)
            if state.senderChainKey.HasField("seed")
            else None,
            f"{field}.senderChainKey.seed",
        ),
        "signing_public_key": _as_bytes(
            bytes(state.senderSigningKey.public)
            if state.senderSigningKey.HasField("public")
            else None,
            f"{field}.senderSigningKey.public",
        ),
        "signing_private_key": private,
        "unused_message_keys": tuple(unused),
    }


def _as_number(value: object, field: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"invalid number value for {field}")
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    raise ValueError(f"invalid number value for {field}")


def _as_string(value: object, field: str) -> str:
    if isinstance(value, str):
        return value
    raise ValueError(f"invalid string value for {field}")


def _as_bytes(value: object, field: str) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise ValueError(f"invalid bytes value for {field}")
