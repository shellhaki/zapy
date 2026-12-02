"""Port of ``persistence/__tests__/group-history.test.ts`` (subset).

The oracle bundle fixtures go through ``encodeGroupHistoryBundle``; the same
helper builds the CDN bytes here.
"""

from __future__ import annotations

import gzip
import time
from typing import Any

from zapy._client.persistence.group_history import (
    WaGroupHistoryBundleInput,
    WaGroupHistoryDeps,
    process_group_history_bundle,
    run_group_history_bundle,
)
from zapy._infra.log import create_noop_logger
from zapy._message.kinds.group_history import encode_group_history_bundle
from zapy._store.contracts.message import WaStoredMessageRecord

GROUP_JID = "120363000000000000@g.us"
ME_PN = "5511999999999@s.whatsapp.net"
ME_LID = "91379841634519@lid"
OTHER = "5511888888888@s.whatsapp.net"

TWO_WEEKS_SECONDS = 1_209_600


def _now_seconds() -> int:
    return int(time.time())


def _message(message_id: str, text: str, **overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "key": {
            "id": message_id,
            "remoteJid": GROUP_JID,
            "fromMe": False,
            "participant": OTHER,
        },
        "message": {"conversation": text},
        "messageTimestamp": _now_seconds(),
    }
    record.update(overrides)
    return record


class _Harness:
    def __init__(self, **overrides: Any) -> None:
        self.persisted: list[WaStoredMessageRecord] = []
        self.emitted: list[Any] = []
        self.downloads = 0
        self.blob = b""

        async def _persist_message_async(record: WaStoredMessageRecord) -> None:
            self.persisted.append(record)

        class _WriteBehind:
            async def persist_message_async(
                inner_self, record: WaStoredMessageRecord
            ) -> None:
                await _persist_message_async(record)

        async def _download_and_decrypt_stream(**kwargs: Any) -> Any:
            self.downloads += 1
            assert kwargs.get("media_type") == "group-history"
            blob = self.blob

            async def _metadata() -> None:
                return None

            class _Stream:
                plaintext = blob
                metadata = staticmethod(_metadata)

            return _Stream()

        class _MediaTransfer:
            async def download_and_decrypt_stream(inner_self, **kwargs: Any) -> Any:
                return await _download_and_decrypt_stream(**kwargs)

        params: dict[str, Any] = {
            "logger": create_noop_logger(),
            "media_transfer": _MediaTransfer(),
            "write_behind": _WriteBehind(),
            "emit_event": self._emit,
            "me_jid": ME_PN,
            "me_lid": ME_LID,
            "get_ab_prop_number": lambda name: TWO_WEEKS_SECONDS,
        }
        params.update(overrides)
        self.deps = WaGroupHistoryDeps(**params)

    def _emit(self, event: str, payload: Any) -> None:
        self.emitted.append(payload)

    def set_blob(self, data: bytes) -> None:
        self.blob = gzip.compress(data)


def _bundle_input(harness: _Harness, **overrides: Any) -> WaGroupHistoryBundleInput:
    bundle: dict[str, Any] = {
        "directPath": "/blob",
        "mediaKey": bytes([1]) * 32,
        "fileSha256": bytes([2]) * 32,
        "fileEncSha256": bytes([3]) * 32,
        "messageHistoryMetadata": {"historyReceivers": [ME_PN]},
    }
    fields: dict[str, Any] = {
        "bundle": bundle,
        "group_jid": GROUP_JID,
        "sender_jid": OTHER,
        "bundle_message_id": "bundle-1",
        "sent_at_seconds": _now_seconds(),
    }
    fields.update(overrides)
    return WaGroupHistoryBundleInput(**fields)


async def test_group_history_skips_bundle_outside_a_group() -> None:
    harness = _Harness()
    await run_group_history_bundle(
        harness.deps, _bundle_input(harness, group_jid="12345@s.whatsapp.net")
    )
    assert harness.downloads == 0
    assert harness.persisted == []
    assert harness.emitted == []


async def test_group_history_skips_bundle_not_addressed_to_account() -> None:
    harness = _Harness()
    bundle_input = _bundle_input(harness)
    bundle_input.bundle["messageHistoryMetadata"] = {
        "historyReceivers": ["someone-else@s.whatsapp.net"]
    }
    await run_group_history_bundle(harness.deps, bundle_input)
    assert harness.downloads == 0
    assert harness.persisted == []


async def test_group_history_skips_expired_bundle() -> None:
    harness = _Harness()
    await run_group_history_bundle(
        harness.deps,
        _bundle_input(harness, sent_at_seconds=_now_seconds() - 4 * TWO_WEEKS_SECONDS),
    )
    assert harness.downloads == 0
    assert harness.persisted == []


async def test_group_history_persists_messages_and_emits_event() -> None:
    harness = _Harness()
    encoding = encode_group_history_bundle(
        [
            _message("m-1", "hello"),
            _message("m-2", "world"),
        ]
    )
    harness.set_blob(encoding.encoded)
    await process_group_history_bundle(harness.deps, _bundle_input(harness))

    assert harness.downloads == 1
    assert [record.id for record in harness.persisted] == ["m-1", "m-2"]
    assert harness.persisted[0].thread_jid == GROUP_JID
    assert harness.persisted[0].message_bytes is not None
    assert len(harness.emitted) == 1
    event = harness.emitted[0]
    assert event.group_jid == GROUP_JID
    assert event.messages_count == 2
    assert event.dropped_count == 0


async def test_group_history_drops_foreign_chat_and_stub_messages() -> None:
    harness = _Harness()
    encoding = encode_group_history_bundle(
        [
            _message("good-1", "hello"),
            _message(
                "foreign-1",
                "nope",
                key={
                    "id": "foreign-1",
                    "remoteJid": "999@g.us",
                    "fromMe": False,
                    "participant": OTHER,
                },
            ),
        ]
    )
    harness.set_blob(encoding.encoded)
    await process_group_history_bundle(harness.deps, _bundle_input(harness))

    assert [record.id for record in harness.persisted] == ["good-1"]
    assert harness.emitted[0].dropped_count == 1


async def test_group_history_addresses_me_by_lid() -> None:
    harness = _Harness(me_jid=None, me_lid=ME_LID)
    bundle_input = _bundle_input(harness)
    bundle_input.bundle["messageHistoryMetadata"] = {"historyReceivers": [ME_LID]}
    encoding = encode_group_history_bundle([_message("m-1", "hello")])
    harness.set_blob(encoding.encoded)
    await process_group_history_bundle(harness.deps, bundle_input)

    assert [record.id for record in harness.persisted] == ["m-1"]
