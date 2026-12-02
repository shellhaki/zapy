"""Tests for the companion history-sync bootstrap (no oracle test file)."""

from __future__ import annotations

import zlib

from google.protobuf import json_format

from zapy._message.messaging.companion_host import (
    HISTORY_SYNC_INITIAL_BOOTSTRAP,
    HISTORY_SYNC_NOTIFICATION_TYPE,
    HistorySyncBootstrapInput,
    PhoneNumberToLidMapping,
    build_history_sync_bootstrap_message,
    build_inline_history_sync_notification,
    encode_history_sync,
)
from zapy._proto import WAProto_pb2


def test_encode_history_sync_deflates_serialized_proto() -> None:
    content = {
        "syncType": "INITIAL_BOOTSTRAP",
        "chunkOrder": 0,
        "progress": 100,
        "conversations": [{"id": "1@s.whatsapp.net"}],
        "pushnames": [{"id": "1@s.whatsapp.net", "pushname": "Ann"}],
        "phoneNumberToLidMappings": [{"pnJid": "1@s.whatsapp.net", "lidJid": "2@lid"}],
    }
    payload = encode_history_sync(content)
    expected = WAProto_pb2.HistorySync()
    json_format.ParseDict(content, expected)
    assert payload == zlib.compress(expected.SerializeToString(), 1)
    assert zlib.decompress(payload) == expected.SerializeToString()


def test_build_inline_notification_wraps_deflated_payload() -> None:
    payload = b"\x01\x02\x03"
    message = build_inline_history_sync_notification(
        HISTORY_SYNC_INITIAL_BOOTSTRAP, payload, chunk_order=2, progress=50
    )
    assert message["type"] == HISTORY_SYNC_NOTIFICATION_TYPE
    notification = message["historySyncNotification"]
    assert notification["syncType"] == HISTORY_SYNC_INITIAL_BOOTSTRAP
    assert notification["chunkOrder"] == 2
    assert notification["progress"] == 50
    assert notification["initialHistBootstrapInlinePayload"] == payload


def test_build_bootstrap_message_defaults_to_empty_sync() -> None:
    result = build_history_sync_bootstrap_message()
    assert result.payload_bytes == len(
        result.message["historySyncNotification"]["initialHistBootstrapInlinePayload"]
    )
    decoded = WAProto_pb2.HistorySync()
    decoded.ParseFromString(
        zlib.decompress(
            result.message["historySyncNotification"][
                "initialHistBootstrapInlinePayload"
            ]
        )
    )
    assert decoded.syncType == WAProto_pb2.HistorySync.HistorySyncType.Value(
        "INITIAL_BOOTSTRAP"
    )
    assert decoded.chunkOrder == 0
    assert decoded.progress == 100
    assert len(decoded.conversations) == 0
    assert len(decoded.phoneNumberToLidMappings) == 0


def test_build_bootstrap_message_carries_mappings_and_nonce() -> None:
    result = build_history_sync_bootstrap_message(
        HistorySyncBootstrapInput(
            phone_number_to_lid_mappings=[
                PhoneNumberToLidMapping(pn_jid="1@s.whatsapp.net", lid_jid="2@lid")
            ],
            conversations=[{"id": "1@s.whatsapp.net"}],
            pushnames=[{"id": "1@s.whatsapp.net", "pushname": "Ann"}],
            companion_meta_nonce="nonce-1",
        )
    )
    decoded = WAProto_pb2.HistorySync()
    decoded.ParseFromString(
        zlib.decompress(
            result.message["historySyncNotification"][
                "initialHistBootstrapInlinePayload"
            ]
        )
    )
    assert [(m.pnJid, m.lidJid) for m in decoded.phoneNumberToLidMappings] == [
        ("1@s.whatsapp.net", "2@lid")
    ]
    assert [c.id for c in decoded.conversations] == ["1@s.whatsapp.net"]
    assert [p.pushname for p in decoded.pushnames] == ["Ann"]
    assert decoded.companionMetaNonce == "nonce-1"
