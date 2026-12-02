"""Tests for ``history_blob.py`` and a ``history_sync.py`` subset."""

from __future__ import annotations

import gzip
from collections.abc import Awaitable
from typing import Any

import pytest

from zapy._client.persistence.history_blob import (
    WaHistoryBlobSource,
    download_history_blob,
    flush_pending_writes,
    open_history_blob_stream,
)
from zapy._client.persistence.history_sync import (
    CONVERSATION_FIELDS,
    HISTORY_SYNC_FIELDS,
    process_history_sync_notification,
    run_history_sync_notification,
)
from zapy._infra.log import create_noop_logger
from zapy._proto import WAProto_pb2


class _Transfer:
    def __init__(self, payload: bytes = b"") -> None:
        self.payload = payload
        self.calls = 0

    async def download_and_decrypt(self, **kwargs: Any) -> bytes:
        self.calls += 1
        return self.payload

    async def download_and_decrypt_stream(self, **kwargs: Any) -> Any:
        self.calls += 1
        payload = self.payload

        async def _metadata() -> None:
            return None

        class _Stream:
            plaintext = payload
            metadata = staticmethod(_metadata)

        return _Stream()


async def test_open_history_blob_stream_prefers_inline_payload() -> None:
    transfer = _Transfer()
    raw = b"hello-history"
    stream = await open_history_blob_stream(
        transfer,
        WaHistoryBlobSource(direct_path=None),
        "history",
        "history sync",
        gzip.compress(raw),
    )
    assert stream.inflated == raw
    await stream.verified
    assert transfer.calls == 0


async def test_open_history_blob_stream_requires_direct_path() -> None:
    transfer = _Transfer()
    with pytest.raises(ValueError, match="missing directPath"):
        await open_history_blob_stream(
            transfer,
            WaHistoryBlobSource(direct_path=None),
            "history",
            "history sync",
        )


async def test_download_history_blob_requires_fields() -> None:
    transfer = _Transfer(b"data")
    with pytest.raises(ValueError, match="missing directPath"):
        await download_history_blob(
            transfer,
            WaHistoryBlobSource(direct_path=None),
            "history",
            "history sync",
        )


async def test_flush_pending_writes_empties_in_place() -> None:
    completed: list[str] = []

    async def _one(value: str) -> None:
        completed.append(value)

    pending: list[Awaitable[None]] = [_one("a"), _one("b")]
    await flush_pending_writes(pending)
    assert pending == []
    assert completed == ["a", "b"]
    await flush_pending_writes([])


def test_history_sync_field_constants_match_wire_numbers() -> None:
    assert HISTORY_SYNC_FIELDS["CONVERSATIONS"] == 2
    assert HISTORY_SYNC_FIELDS["CHUNK_ORDER"] == 5
    assert HISTORY_SYNC_FIELDS["PROGRESS"] == 6
    assert HISTORY_SYNC_FIELDS["PUSHNAMES"] == 7
    assert HISTORY_SYNC_FIELDS["PHONE_NUMBER_TO_LID_MAPPINGS"] == 15
    assert HISTORY_SYNC_FIELDS["NCT_SALT"] == 19
    assert HISTORY_SYNC_FIELDS["INLINE_CONTACTS"] == 20
    assert CONVERSATION_FIELDS["ID"] == 1
    assert CONVERSATION_FIELDS["MESSAGES"] == 2


class _WriteBehind:
    def __init__(self) -> None:
        self.messages: list[Any] = []
        self.threads: list[Any] = []
        self.contacts: list[Any] = []

    async def persist_message_async(self, record: Any) -> None:
        self.messages.append(record)

    async def persist_thread_async(self, record: Any) -> None:
        self.threads.append(record)

    async def persist_contact_async(self, record: Any) -> None:
        self.contacts.append(record)


emitted: list[Any] = []


def _sync_bytes() -> bytes:
    sync = WAProto_pb2.HistorySync()
    sync.syncType = WAProto_pb2.HistorySync.HistorySyncType.RECENT
    sync.chunkOrder = 3
    sync.progress = 50
    conversation = sync.conversations.add()
    conversation.id = "5511999999999@s.whatsapp.net"
    conversation.name = "Alice"
    history_msg = conversation.messages.add()
    history_msg.message.key.id = "ABC123"
    history_msg.message.key.remoteJid = "5511999999999@s.whatsapp.net"
    history_msg.message.key.fromMe = False
    history_msg.message.message.conversation = "hello"
    history_msg.message.messageTimestamp = 1_700_000_000
    return bytes(sync.SerializeToString())


async def test_history_sync_skips_notification_without_sync_type() -> None:
    from zapy._client.persistence.history_sync import WaHistorySyncDeps

    events: list[Any] = []
    deps = WaHistorySyncDeps(
        logger=create_noop_logger(),
        media_transfer=_Transfer(),
        write_behind=_WriteBehind(),
        emit_event=lambda event, payload: events.append((event, payload)),
    )
    await run_history_sync_notification(deps, {})
    assert events == []


async def test_history_sync_skips_unhandled_type_but_still_acks() -> None:
    from zapy._client.persistence.history_sync import WaHistorySyncDeps

    events: list[Any] = []
    acked: list[int] = []

    async def _on_processed(sync_type: int) -> None:
        acked.append(sync_type)

    deps = WaHistorySyncDeps(
        logger=create_noop_logger(),
        media_transfer=_Transfer(),
        write_behind=_WriteBehind(),
        emit_event=lambda event, payload: events.append((event, payload)),
        on_processed=_on_processed,
    )
    await process_history_sync_notification(deps, {"syncType": 1})
    assert events == []
    assert acked == [1]


async def test_history_sync_applies_chunk_and_emits_event() -> None:
    global emitted
    emitted = []
    behind = _WriteBehind()
    transfer = _Transfer()
    acked: list[int] = []

    async def _on_processed(sync_type: int) -> None:
        acked.append(sync_type)

    from zapy._client.persistence.history_sync import WaHistorySyncDeps

    deps = WaHistorySyncDeps(
        logger=create_noop_logger(),
        media_transfer=transfer,
        write_behind=behind,
        emit_event=lambda event, payload: emitted.append((event, payload)),
        chunk_id="chunk-9",
        on_processed=_on_processed,
    )
    notification = {
        "syncType": 3,
        "initialHistBootstrapInlinePayload": gzip.compress(_sync_bytes()),
    }
    await process_history_sync_notification(deps, notification)

    assert len(behind.messages) == 1
    assert behind.messages[0].id == "ABC123"
    assert behind.messages[0].thread_jid == "5511999999999@s.whatsapp.net"
    assert behind.messages[0].message_bytes is not None
    assert len(behind.threads) == 1
    assert behind.threads[0].jid == "5511999999999@s.whatsapp.net"
    assert behind.threads[0].name == "Alice"
    assert len(emitted) == 1
    name, event = emitted[0]
    assert name == "history_sync_chunk"
    assert event.messages_count == 1
    assert event.conversations_count == 1
    assert event.chunk_order == 3
    assert event.progress == 50
    assert acked == [3]


async def test_history_sync_string_sync_type_resolves() -> None:
    global emitted
    emitted = []
    behind = _WriteBehind()

    from zapy._client.persistence.history_sync import WaHistorySyncDeps

    deps = WaHistorySyncDeps(
        logger=create_noop_logger(),
        media_transfer=_Transfer(),
        write_behind=behind,
        emit_event=lambda event, payload: emitted.append((event, payload)),
        chunk_id="chunk-10",
    )
    await process_history_sync_notification(
        deps,
        {
            "syncType": "RECENT",
            "initialHistBootstrapInlinePayload": gzip.compress(_sync_bytes()),
        },
    )
    assert len(behind.messages) == 1
    assert emitted[0][1].sync_type == 3
