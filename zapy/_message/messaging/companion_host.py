"""Companion history-sync bootstrap (mirrors ``companion-host.ts``)."""

from __future__ import annotations

import zlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from google.protobuf import json_format

from zapy._proto import WAProto_pb2

# Verbatim ``proto.Message.ProtocolMessage.Type`` row used by the bootstrap.
HISTORY_SYNC_NOTIFICATION_TYPE: int = 5

# Verbatim ``proto.Message.HistorySyncType`` / ``HistorySync.HistorySyncType``.
HISTORY_SYNC_INITIAL_BOOTSTRAP: int = 0


@dataclass(frozen=True, slots=True)
class PhoneNumberToLidMapping:
    """A PN-to-LID mapping carried inside a history sync (one per chat peer)."""

    pn_jid: str = ""
    lid_jid: str = ""


@dataclass(frozen=True, slots=True)
class HistorySyncBootstrapInput:
    """Chat-peer PN/LID pairs, conversations and pushnames for the bootstrap."""

    phone_number_to_lid_mappings: Sequence[PhoneNumberToLidMapping] = ()
    conversations: Sequence[Mapping[str, Any]] = ()
    pushnames: Sequence[Mapping[str, Any]] = ()
    companion_meta_nonce: str | None = None


@dataclass(frozen=True, slots=True)
class HistorySyncBootstrapResult:
    """Inline bootstrap protocol message plus its deflated payload size."""

    message: dict[str, Any] = field(default_factory=dict)
    payload_bytes: int = 0


def _history_sync_to_dict(
    content: Mapping[str, Any] | WAProto_pb2.HistorySync,
) -> dict[str, Any]:
    if isinstance(content, WAProto_pb2.HistorySync):
        return json_format.MessageToDict(content, preserving_proto_field_name=False)
    return dict(content)


def encode_history_sync(
    content: Mapping[str, Any] | WAProto_pb2.HistorySync,
) -> bytes:
    """Serialize a ``HistorySync`` and zlib-deflate it (level 1, like the phone)."""
    history_sync = WAProto_pb2.HistorySync()
    json_format.ParseDict(_history_sync_to_dict(content), history_sync)
    return zlib.compress(history_sync.SerializeToString(), 1)


def build_inline_history_sync_notification(
    sync_type: int,
    deflated_payload: bytes | bytearray,
    *,
    chunk_order: int = 0,
    progress: int = 100,
) -> dict[str, Any]:
    """Wrap a deflated ``HistorySync`` inline in a history-sync notification."""
    return {
        "type": HISTORY_SYNC_NOTIFICATION_TYPE,
        "historySyncNotification": {
            "syncType": sync_type,
            "chunkOrder": chunk_order,
            "progress": progress,
            "initialHistBootstrapInlinePayload": bytes(deflated_payload),
        },
    }


def build_history_sync_bootstrap_message(
    history_input: HistorySyncBootstrapInput | None = None,
) -> HistorySyncBootstrapResult:
    """Build the ``INITIAL_BOOTSTRAP`` notification a mobile pushes to a link."""
    resolved = history_input or HistorySyncBootstrapInput()
    history_sync: dict[str, Any] = {
        "syncType": "INITIAL_BOOTSTRAP",
        "chunkOrder": 0,
        "progress": 100,
        "conversations": list(resolved.conversations),
        "pushnames": list(resolved.pushnames),
        "phoneNumberToLidMappings": [
            {"pnJid": mapping.pn_jid, "lidJid": mapping.lid_jid}
            for mapping in resolved.phone_number_to_lid_mappings
        ],
    }
    if resolved.companion_meta_nonce is not None:
        history_sync["companionMetaNonce"] = resolved.companion_meta_nonce
    payload = encode_history_sync(history_sync)
    message = build_inline_history_sync_notification(
        HISTORY_SYNC_INITIAL_BOOTSTRAP, payload
    )
    return HistorySyncBootstrapResult(message=message, payload_bytes=len(payload))


__all__ = [
    "HISTORY_SYNC_INITIAL_BOOTSTRAP",
    "HISTORY_SYNC_NOTIFICATION_TYPE",
    "HistorySyncBootstrapInput",
    "HistorySyncBootstrapResult",
    "PhoneNumberToLidMapping",
    "build_history_sync_bootstrap_message",
    "build_inline_history_sync_notification",
    "encode_history_sync",
]
