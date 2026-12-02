"""Port of ``persistence/__tests__/WriteBehindPersistence.test.ts``."""

from __future__ import annotations

import asyncio
from typing import Any

from zapy._client.persistence.write_behind_persistence import (
    WaWriteBehindOptions,
    WriteBehindPersistence,
    WriteBehindStores,
)
from zapy._infra.log import create_noop_logger
from zapy._store.contracts.contact import WaStoredContactRecord
from zapy._store.contracts.message import WaStoredMessageRecord
from zapy._store.contracts.thread import WaStoredThreadRecord


class _Stores:
    def __init__(self) -> None:
        self.messages: list[Any] = []
        self.threads: list[Any] = []
        self.contacts: list[Any] = []
        self.hooks: dict[str, Any] = {}

    async def upsert(self, record: Any) -> None:
        hook = self.hooks.get(type(record).__name__)
        if hook is not None:
            await hook(record)
            return
        if isinstance(record, WaStoredMessageRecord):
            self.messages.append(record)
        elif isinstance(record, WaStoredThreadRecord):
            self.threads.append(record)
        elif isinstance(record, WaStoredContactRecord):
            self.contacts.append(record)

    async def upsert_batch(self, records: list[Any]) -> None:
        for record in records:
            await self.upsert(record)

    def persistence(self) -> WriteBehindPersistence:
        return WriteBehindPersistence(
            WriteBehindStores(
                message_store=self,  # type: ignore[arg-type]
                thread_store=self,  # type: ignore[arg-type]
                contact_store=self,  # type: ignore[arg-type]
            ),
            create_noop_logger(),
            WaWriteBehindOptions(),
        )


async def test_write_behind_merges_partial_contact_upserts() -> None:
    stores = _Stores()
    release: asyncio.Future[None] = asyncio.get_running_loop().create_future()

    async def _blocking(record: WaStoredContactRecord) -> None:
        if record.jid == "block@s.whatsapp.net":
            await release
        stores.contacts.append(record)

    stores.hooks["WaStoredContactRecord"] = _blocking
    behind = stores.persistence()

    behind.persist_contact(
        WaStoredContactRecord(jid="block@s.whatsapp.net", last_updated_ms=1)
    )
    behind.persist_contact(
        WaStoredContactRecord(
            jid="5511999999999@s.whatsapp.net",
            push_name="Alice",
            last_updated_ms=100,
        )
    )
    behind.persist_contact(
        WaStoredContactRecord(jid="5511999999999@s.whatsapp.net", last_updated_ms=200)
    )

    release.set_result(None)
    await behind.flush(2000)

    target = [
        record
        for record in stores.contacts
        if record.jid == "5511999999999@s.whatsapp.net"
    ]
    assert len(target) == 1
    assert target[0].push_name == "Alice"
    assert target[0].last_updated_ms == 200


async def test_write_behind_merges_partial_thread_upserts() -> None:
    stores = _Stores()
    release: asyncio.Future[None] = asyncio.get_running_loop().create_future()

    async def _blocking(record: WaStoredThreadRecord) -> None:
        if record.jid == "block-thread@s.whatsapp.net":
            await release
        stores.threads.append(record)

    stores.hooks["WaStoredThreadRecord"] = _blocking
    behind = stores.persistence()

    behind.persist_thread(WaStoredThreadRecord(jid="block-thread@s.whatsapp.net"))
    behind.persist_thread(
        WaStoredThreadRecord(
            jid="thread@s.whatsapp.net", name="Project", unread_count=2
        )
    )
    behind.persist_thread(
        WaStoredThreadRecord(jid="thread@s.whatsapp.net", archived=True)
    )

    release.set_result(None)
    await behind.flush(2000)

    target = [
        record for record in stores.threads if record.jid == "thread@s.whatsapp.net"
    ]
    assert len(target) == 1
    assert target[0].name == "Project"
    assert target[0].unread_count == 2
    assert target[0].archived is True


async def test_write_behind_merges_partial_thread_ephemeral_fields() -> None:
    stores = _Stores()
    release: asyncio.Future[None] = asyncio.get_running_loop().create_future()

    async def _blocking(record: WaStoredThreadRecord) -> None:
        if record.jid == "block-thread@s.whatsapp.net":
            await release
        stores.threads.append(record)

    stores.hooks["WaStoredThreadRecord"] = _blocking
    behind = stores.persistence()

    behind.persist_thread(WaStoredThreadRecord(jid="block-thread@s.whatsapp.net"))
    behind.persist_thread(
        WaStoredThreadRecord(jid="thread@s.whatsapp.net", ephemeral_expiration=86_400)
    )
    behind.persist_thread(
        WaStoredThreadRecord(
            jid="thread@s.whatsapp.net", ephemeral_setting_timestamp=1_751_808_692
        )
    )

    release.set_result(None)
    await behind.flush(2000)

    target = [
        record for record in stores.threads if record.jid == "thread@s.whatsapp.net"
    ]
    assert len(target) == 1
    assert target[0].ephemeral_expiration == 86_400
    assert target[0].ephemeral_setting_timestamp == 1_751_808_692


async def test_write_behind_flush_and_destroy_expose_remaining_entries() -> None:
    stores = _Stores()
    release: asyncio.Future[None] = asyncio.get_running_loop().create_future()

    async def _blocking(record: WaStoredMessageRecord) -> None:
        if record.id == "blocked":
            await release

    stores.hooks["WaStoredMessageRecord"] = _blocking
    behind = stores.persistence()

    behind.persist_message(
        WaStoredMessageRecord(
            id="blocked", thread_jid="thread@s.whatsapp.net", from_me=False
        )
    )

    flush_result = await behind.flush(10)
    assert flush_result.remaining > 0

    destroy_result = await behind.destroy(10)
    assert destroy_result.remaining > 0

    release.set_result(None)
    final_flush = await behind.flush(2000)
    assert final_flush.remaining == 0


async def test_write_behind_restart_re_arms_queues_after_destroy() -> None:
    stores = _Stores()
    behind = stores.persistence()

    await behind.destroy(10)
    behind.restart()
    behind.persist_contact(
        WaStoredContactRecord(jid="after-restart@s.whatsapp.net", last_updated_ms=1)
    )
    await behind.flush(2000)

    assert len(stores.contacts) == 1
    assert stores.contacts[0].jid == "after-restart@s.whatsapp.net"


def test_write_behind_restart_is_noop_when_queues_are_live() -> None:
    behind = _Stores().persistence()
    behind.restart()
    behind.restart()


async def test_write_behind_destroy_blocks_new_enqueues_until_restart() -> None:
    behind = _Stores().persistence()
    await behind.destroy(10)
    try:
        behind.persist_contact(
            WaStoredContactRecord(jid="x@s.whatsapp.net", last_updated_ms=1)
        )
    except RuntimeError as error:
        assert "destroyed" in str(error)
    else:
        raise AssertionError("expected persist after destroy to raise")
    behind.restart()
    behind.persist_contact(
        WaStoredContactRecord(jid="x@s.whatsapp.net", last_updated_ms=1)
    )
    await behind.flush(2000)
