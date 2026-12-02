"""Port of ``src/store/memory/__tests__/chat-metadata.store.test.ts`` plus the
device-list and app-state sections of ``memory-providers.test.ts``.
"""

from __future__ import annotations

import pytest

from zapy._store.contracts.appstate import (
    WaAppStateCollectionStateUpdate,
    WaAppStateSyncKey,
)
from zapy._store.memory.appstate import (
    WaAppStateMemoryStore,
    WaAppStateMemoryStoreOptions,
)
from zapy._store.memory.chat_metadata import (
    WaChatMetadataMemoryStore,
    WaChatMetadataMemoryStoreOptions,
    WaChatMetadataMemoryStoreRecord,
)
from zapy._store.memory.device_list import (
    WaDeviceListMemoryStore,
    WaDeviceListMemoryStoreOptions,
    WaDeviceListMemoryStoreRecord,
)

_JID = "5511999999999@lid"


async def test_chat_metadata_round_trips_disappearing_settings() -> None:
    import time

    store = WaChatMetadataMemoryStore(60_000)
    await store.upsert_chat_metadata(
        WaChatMetadataMemoryStoreRecord(
            chat_jid=_JID,
            ephemeral_expiration=86_400,
            ephemeral_setting_timestamp=1_751_808_692,
            updated_at_ms=int(time.time() * 1000),
        )
    )

    snapshot = await store.get_chat_metadata(_JID)
    assert snapshot is not None
    assert snapshot.ephemeral_expiration == 86_400
    assert snapshot.ephemeral_setting_timestamp == 1_751_808_692
    await store.destroy()


async def test_chat_metadata_expires_entries_past_the_ttl() -> None:
    store = WaChatMetadataMemoryStore(1_000)
    updated_at_ms = 10_000
    await store.upsert_chat_metadata(
        WaChatMetadataMemoryStoreRecord(
            chat_jid=_JID, ephemeral_expiration=60, updated_at_ms=updated_at_ms
        )
    )

    assert await store.get_chat_metadata(_JID, updated_at_ms + 500) is not None
    assert await store.get_chat_metadata(_JID, updated_at_ms + 1_500) is None
    await store.destroy()


async def test_chat_metadata_evicts_oldest_entry_at_capacity() -> None:
    import time

    store = WaChatMetadataMemoryStore(
        60_000, WaChatMetadataMemoryStoreOptions(max_chats=2)
    )
    updated_at_ms = int(time.time() * 1000)
    for jid in ("a@lid", "b@lid", "c@lid"):
        await store.upsert_chat_metadata(
            WaChatMetadataMemoryStoreRecord(
                chat_jid=jid, ephemeral_expiration=60, updated_at_ms=updated_at_ms
            )
        )

    assert await store.get_chat_metadata("a@lid") is None
    assert await store.get_chat_metadata("b@lid") is not None
    assert await store.get_chat_metadata("c@lid") is not None
    await store.destroy()


def test_chat_metadata_rejects_non_positive_ttl() -> None:
    with pytest.raises(ValueError, match="positive finite number"):
        WaChatMetadataMemoryStore(0)


async def test_chat_metadata_deletes_and_clears() -> None:
    import time

    store = WaChatMetadataMemoryStore(60_000)
    await store.upsert_chat_metadata(
        WaChatMetadataMemoryStoreRecord(
            chat_jid=_JID,
            ephemeral_expiration=60,
            updated_at_ms=int(time.time() * 1000),
        )
    )

    assert await store.delete_chat_metadata(_JID) == 1
    assert await store.delete_chat_metadata(_JID) == 0

    await store.upsert_chat_metadata(
        WaChatMetadataMemoryStoreRecord(
            chat_jid=_JID,
            ephemeral_expiration=60,
            updated_at_ms=int(time.time() * 1000),
        )
    )
    await store.clear()
    assert await store.get_chat_metadata(_JID) is None
    await store.destroy()


async def test_memory_device_list_store_evicts_oldest_at_capacity() -> None:
    store = WaDeviceListMemoryStore(10, WaDeviceListMemoryStoreOptions(max_users=1))
    await store.upsert_user_devices_batch(
        [
            WaDeviceListMemoryStoreRecord(
                user_jid="u1@s.whatsapp.net",
                device_jids=("u1:1@s.whatsapp.net",),
                updated_at_ms=0,
            ),
            WaDeviceListMemoryStoreRecord(
                user_jid="u2@s.whatsapp.net",
                device_jids=("u2:1@s.whatsapp.net",),
                updated_at_ms=0,
            ),
        ]
    )

    u1_devices, u2_devices = await store.get_user_devices_batch(
        ["u1@s.whatsapp.net", "u2@s.whatsapp.net"], 0
    )
    assert u1_devices is None
    assert u2_devices is not None
    await store.destroy()


async def test_memory_app_state_store_covers_key_and_collection_workflows() -> None:
    store = WaAppStateMemoryStore(
        None,
        WaAppStateMemoryStoreOptions(max_sync_keys=10, max_collection_entries=10),
    )
    key_id = bytes([0, 1, 0, 0, 0, 1])
    inserted = await store.upsert_sync_keys(
        [WaAppStateSyncKey(key_id=key_id, key_data=bytes([9]), timestamp=1)]
    )
    assert inserted == 1
    assert await store.get_sync_key_data_batch([]) == []
    assert await store.get_sync_key_data_batch([key_id, bytes([9, 9, 9]), key_id]) == [
        bytes([9]),
        None,
        bytes([9]),
    ]

    await store.set_collection_states(
        [
            WaAppStateCollectionStateUpdate(
                collection="regular",
                version=2,
                hash=bytes(128),
                index_value_map={"a": bytes([1])},
            )
        ]
    )
    state = await store.get_collection_state("regular")
    assert state.version == 2
    states = await store.get_collection_states(["regular", "critical_block"])
    assert len(states) == 2
    assert states[0].version == 2
    assert states[1].initialized is False
