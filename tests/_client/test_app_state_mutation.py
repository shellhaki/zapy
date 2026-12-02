"""App-state mutation coordinator tests (mirrors the app-state cases)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

# NOTE: the store import stays first — importing `zapy._auth.types` before
# any `zapy._store` module trips a pre-existing store/auth/signal cycle.
from zapy._store.memory.message import WaMessageMemoryStore
from zapy._store.contracts.message import WaStoredMessageRecord
from zapy._client.coordinators.app_state_mutation import (
    WaAppStateCollectionSyncResult,
    WaAppStateMessageKey,
    WaAppStateMutation,
    WaAppStateMutationCoordinator,
    WaAppStateMutationInput,
    WaAppStateSyncClient,
    WaAppStateSyncOptions,
    WaAppStateSyncResult,
    WaBroadcastListParticipant,
    WaClearChatOptions,
    WaDeleteChatOptions,
    WaDeleteMessageForMeOptions,
    WaMediaTransferClient,
    WaSetBroadcastListInput,
    WaSetStatusPrivacyInput,
)
from zapy._infra.log import create_noop_logger
from zapy._message.messaging import ServerClock, create_server_clock


class _FixedClock(ServerClock):
    def __init__(self, now_ms: int) -> None:
        self._now_ms = now_ms

    def now_ms(self) -> int:
        return self._now_ms

    def now_seconds(self) -> int:
        return self._now_ms // 1000


class _FakeMediaTransfer(WaMediaTransferClient):
    async def download_and_decrypt(self, options: Mapping[str, Any]) -> bytes:
        raise AssertionError("no blob downloads in these tests")


class _FakeSyncClient(WaAppStateSyncClient):
    def __init__(
        self,
        impl: Callable[[WaAppStateSyncOptions], Awaitable[WaAppStateSyncResult]],
    ) -> None:
        self._impl = impl
        self.calls: list[WaAppStateSyncOptions | None] = []

    async def sync(
        self, options: WaAppStateSyncOptions | None = None
    ) -> WaAppStateSyncResult:
        self.calls.append(options)
        return await self._impl(
            options if options is not None else WaAppStateSyncOptions()
        )


def _sync_result(
    pending: list[WaAppStateMutationInput], state: str
) -> WaAppStateSyncResult:
    collections: list[str] = []
    for mutation in pending:
        if mutation.collection not in collections:
            collections.append(mutation.collection)
    return WaAppStateSyncResult(
        collections=[
            WaAppStateCollectionSyncResult(collection=collection, state=state)
            for collection in collections
        ]
    )


def _make_coordinator(
    message_store: WaMessageMemoryStore,
    sync_impl: Any,
    clock: ServerClock | None = None,
    **overrides: Any,
) -> tuple[WaAppStateMutationCoordinator, _FakeSyncClient]:
    fake = _FakeSyncClient(sync_impl)
    coordinator = WaAppStateMutationCoordinator(
        logger=create_noop_logger(),
        message_store=message_store,
        app_state_sync=fake,
        media_transfer=_FakeMediaTransfer(),
        is_connected=lambda: True,
        server_clock=clock or create_server_clock(lambda: None),
        **overrides,
    )
    return coordinator, fake


def _record(
    stanza_id: str,
    thread_jid: str,
    from_me: bool,
    timestamp_ms: int,
    participant_jid: str | None = None,
) -> WaStoredMessageRecord:
    return WaStoredMessageRecord(
        id=stanza_id,
        thread_jid=thread_jid,
        from_me=from_me,
        participant_jid=participant_jid,
        timestamp_ms=timestamp_ms,
    )


async def _collect_sync(
    sync_calls: list[list[WaAppStateMutationInput]], state: str = "success"
) -> Any:
    async def _impl(options: WaAppStateSyncOptions) -> WaAppStateSyncResult:
        pending = list(options.pending_mutations or [])
        sync_calls.append(pending)
        return _sync_result(pending, state)

    return _impl


async def test_flushes_queued_mutations_while_sync_in_flight() -> None:
    message_store = WaMessageMemoryStore()
    sync_calls: list[list[WaAppStateMutationInput]] = []
    first_started = asyncio.Event()
    release = asyncio.Event()

    async def _impl(options: WaAppStateSyncOptions) -> WaAppStateSyncResult:
        pending = list(options.pending_mutations or [])
        sync_calls.append(pending)
        if len(sync_calls) == 1:
            first_started.set()
            await release.wait()
        return _sync_result(pending, "success")

    coordinator, _fake = _make_coordinator(message_store, _impl)
    first = asyncio.ensure_future(
        coordinator.set_chat_mute("551100000000@s.whatsapp.net", False)
    )
    await first_started.wait()
    second = asyncio.ensure_future(
        coordinator.set_chat_pin("551100000000@s.whatsapp.net", False)
    )
    release.set()
    await asyncio.gather(first, second)
    assert len(sync_calls) == 2
    assert len(sync_calls[0]) == 1
    assert len(sync_calls[1]) == 1
    import json as _json

    assert _json.loads(sync_calls[0][0].index)[0] == "mute"
    assert _json.loads(sync_calls[1][0].index)[0] == "pin_v1"


async def test_accepts_legacy_index_arg_names() -> None:
    import json as _json

    sync_calls: list[list[WaAppStateMutationInput]] = []
    coordinator, _fake = _make_coordinator(
        WaMessageMemoryStore(),
        await _collect_sync(sync_calls),
        _FixedClock(1_000),
    )
    await coordinator.set({"schema": "LabelEdit", "labelId": "7", "name": "a"})
    await coordinator.set({"schema": "LabelEdit", "id": "7", "name": "a"})
    await coordinator.set(
        {"schema": "LabelEdit", "id": "7", "labelId": None, "name": "a"}
    )
    await coordinator.set(
        {"schema": "LabelEdit", "labelId": None, "id": "7", "name": "a"}
    )
    await coordinator.set(
        {"schema": "LabelEdit", "labelId": "7", "id": "9", "name": "a"}
    )
    await coordinator.remove({"schema": "BusinessBroadcastCampaign", "campaign": "c1"})
    assert len(sync_calls) == 6
    assert sync_calls[0][0].index == _json.dumps(["label_edit", "7"])
    for i in range(1, 5):
        assert sync_calls[i][0] == sync_calls[0][0]
    assert sync_calls[5][0].index == _json.dumps(["business_broadcast_campaign", "c1"])


async def test_emits_pin_plus_archive_when_pinning_chat() -> None:
    import json as _json

    message_store = WaMessageMemoryStore()
    await message_store.upsert(
        _record("m1", "551100000000@s.whatsapp.net", True, 1_000)
    )
    sync_calls: list[list[WaAppStateMutationInput]] = []
    coordinator, _fake = _make_coordinator(
        message_store, await _collect_sync(sync_calls)
    )
    await coordinator.set_chat_pin("551100000000@s.whatsapp.net", True)
    assert len(sync_calls) == 1
    assert len(sync_calls[0]) == 2
    actions = [_json.loads(mutation.index)[0] for mutation in sync_calls[0]]
    assert actions == ["pin_v1", "archive"]
    archive_mutation = sync_calls[0][1]
    assert archive_mutation.operation == "set"
    assert archive_mutation.value is not None
    assert archive_mutation.value["archiveChatAction"]["archived"] is False
    assert (
        len(archive_mutation.value["archiveChatAction"]["messageRange"]["messages"])
        == 1
    )
    assert isinstance(sync_calls[0][0].value, dict)
    assert isinstance(sync_calls[0][0].value["timestamp"], int)
    assert isinstance(archive_mutation.value["timestamp"], int)


async def test_emits_mutation_send_for_local_action_only() -> None:
    sent: list[dict[str, Any]] = []
    inbound: list[dict[str, Any]] = []
    coordinator, _fake = _make_coordinator(
        WaMessageMemoryStore(),
        await _collect_sync([]),
        _FixedClock(1_000_000),
        emit_mutation=inbound.append,
        emit_mutation_send=sent.append,
    )
    await coordinator.set_chat_mute("551100000000@s.whatsapp.net", True, 2_000_000)
    send = next((event for event in sent if event.get("schema") == "Mute"), None)
    assert send is not None
    assert send.get("source") == "local"
    assert send.get("chatJid") == "551100000000@s.whatsapp.net"
    assert send.get("muted") is True
    assert inbound == []


async def test_flushes_only_targeted_collections() -> None:
    message_store = WaMessageMemoryStore()
    await message_store.upsert(
        _record("m1", "551100000000@s.whatsapp.net", True, 1_000)
    )
    seen: list[tuple[list[str] | None, int]] = []

    async def _impl(options: WaAppStateSyncOptions) -> WaAppStateSyncResult:
        pending = list(options.pending_mutations or [])
        seen.append(
            (
                list(options.collections or [])
                if options.collections is not None
                else None,
                len(pending),
            )
        )
        return _sync_result(pending, "success")

    coordinator, _fake = _make_coordinator(message_store, _impl)
    await coordinator.set_chat_pin("551100000000@s.whatsapp.net", True)
    assert len(seen) == 1
    assert seen[0][1] == 2
    assert seen[0][0] == ["regular_low"]


async def test_archive_includes_message_range_and_auto_unpin() -> None:
    message_store = WaMessageMemoryStore()
    await message_store.upsert(
        _record("gm1", "120@g.us", False, 2_000, "551199999999@s.whatsapp.net")
    )
    await message_store.upsert(_record("gm2", "120@g.us", True, 3_000))
    sync_calls: list[list[WaAppStateMutationInput]] = []
    coordinator, _fake = _make_coordinator(
        message_store, await _collect_sync(sync_calls)
    )
    await coordinator.set_chat_archive("120@g.us", True)
    assert len(sync_calls) == 1
    assert len(sync_calls[0]) == 2
    archive_mutation = sync_calls[0][0]
    assert archive_mutation.operation == "set"
    assert archive_mutation.value is not None
    message_range = archive_mutation.value["archiveChatAction"]["messageRange"]
    assert len(message_range["messages"]) == 2
    incoming = next(
        message
        for message in message_range["messages"]
        if message["key"]["id"] == "gm1"
    )
    assert incoming["key"]["remoteJid"] == "120@g.us"
    assert incoming["key"]["participant"] == "551199999999@s.whatsapp.net"
    assert message_range["lastMessageTimestamp"] == 3
    pin_mutation = sync_calls[0][1]
    assert pin_mutation.operation == "set"
    assert pin_mutation.value is not None
    assert pin_mutation.value["pinAction"]["pinned"] is False


async def test_archive_preserves_device_participant_jid() -> None:
    message_store = WaMessageMemoryStore()
    await message_store.upsert(
        _record("gm1", "120@g.us", False, 2_000, "551199999999:1@lid")
    )
    sync_calls: list[list[WaAppStateMutationInput]] = []
    coordinator, _fake = _make_coordinator(
        message_store, await _collect_sync(sync_calls)
    )
    await coordinator.set_chat_archive("120@g.us", False)
    assert len(sync_calls) == 1
    assert len(sync_calls[0]) == 1
    archive_mutation = sync_calls[0][0]
    assert archive_mutation.value is not None
    message_range = archive_mutation.value["archiveChatAction"]["messageRange"]
    assert len(message_range["messages"]) == 1
    assert message_range["messages"][0]["key"]["participant"] == "551199999999:1@lid"


async def test_archive_skips_group_messages_without_participant() -> None:
    message_store = WaMessageMemoryStore()
    await message_store.upsert(_record("gm_missing", "120@g.us", False, 5_000))
    await message_store.upsert(
        _record("gm_valid", "120@g.us", False, 4_000, "551199999999:2@lid")
    )
    sync_calls: list[list[WaAppStateMutationInput]] = []
    coordinator, _fake = _make_coordinator(
        message_store, await _collect_sync(sync_calls)
    )
    await coordinator.set_chat_archive("120@g.us", False)
    assert len(sync_calls) == 1
    archive_mutation = sync_calls[0][0]
    assert archive_mutation.value is not None
    message_range = archive_mutation.value["archiveChatAction"]["messageRange"]
    assert len(message_range["messages"]) == 1
    assert message_range["messages"][0]["key"]["id"] == "gm_valid"
    assert message_range["messages"][0]["key"]["participant"] == "551199999999:2@lid"
    assert message_range["lastMessageTimestamp"] == 4


async def test_keeps_pending_mutations_after_blocked_flush() -> None:
    import json as _json

    sync_calls: list[list[WaAppStateMutationInput]] = []
    attempts = 0

    async def _impl(options: WaAppStateSyncOptions) -> WaAppStateSyncResult:
        nonlocal attempts
        attempts += 1
        pending = list(options.pending_mutations or [])
        sync_calls.append(pending)
        return _sync_result(pending, "blocked" if attempts == 1 else "success")

    coordinator, _fake = _make_coordinator(WaMessageMemoryStore(), _impl)
    try:
        await coordinator.set_chat_mute("551100000000@s.whatsapp.net", False)
    except ValueError as error:
        assert "flush incomplete" in str(error.args[0])
    else:
        raise AssertionError("expected ValueError")
    await coordinator.flush_mutations()
    assert len(sync_calls) == 2
    assert len(sync_calls[0]) == 1
    assert len(sync_calls[1]) == 1
    assert sync_calls[0][0].index == sync_calls[1][0].index
    assert _json.loads(sync_calls[0][0].index)[0] == "mute"


async def test_emits_read_clear_delete_with_expected_indexes() -> None:
    import json as _json

    message_store = WaMessageMemoryStore()
    await message_store.upsert(
        _record("m1", "551100000000@s.whatsapp.net", True, 1_000)
    )
    sync_calls: list[list[WaAppStateMutationInput]] = []
    coordinator, _fake = _make_coordinator(
        message_store, await _collect_sync(sync_calls)
    )
    await coordinator.set_chat_read("551100000000@s.whatsapp.net", True)
    await coordinator.clear_chat(
        "551100000000@s.whatsapp.net",
        WaClearChatOptions(delete_starred=True, delete_media=False),
    )
    await coordinator.delete_chat(
        "551100000000@s.whatsapp.net", WaDeleteChatOptions(delete_media=True)
    )
    assert len(sync_calls) == 3
    assert _json.loads(sync_calls[0][0].index)[0] == "markChatAsRead"
    assert _json.loads(sync_calls[1][0].index) == [
        "clearChat",
        "551100000000@s.whatsapp.net",
        "1",
        "0",
    ]
    assert _json.loads(sync_calls[2][0].index) == [
        "deleteChat",
        "551100000000@s.whatsapp.net",
        "1",
    ]


async def test_emits_archive_and_unpin_before_lock() -> None:
    import json as _json

    message_store = WaMessageMemoryStore()
    await message_store.upsert(
        _record("m1", "551100000000@s.whatsapp.net", True, 1_000)
    )
    sync_calls: list[list[WaAppStateMutationInput]] = []
    coordinator, _fake = _make_coordinator(
        message_store, await _collect_sync(sync_calls)
    )
    await coordinator.set_chat_lock("551100000000@s.whatsapp.net", True)
    assert len(sync_calls) == 1
    assert len(sync_calls[0]) == 3
    actions = [_json.loads(mutation.index)[0] for mutation in sync_calls[0]]
    assert actions == ["archive", "pin_v1", "lock"]
    lock_mutation = sync_calls[0][2]
    assert lock_mutation.operation == "set"
    assert lock_mutation.value is not None
    assert lock_mutation.value["lockChatAction"]["locked"] is True


async def test_emits_star_with_message_key_index() -> None:
    import json as _json

    sync_calls: list[list[WaAppStateMutationInput]] = []
    coordinator, _fake = _make_coordinator(
        WaMessageMemoryStore(), await _collect_sync(sync_calls)
    )
    await coordinator.set_message_star(
        WaAppStateMessageKey(
            chat_jid="120@g.us",
            id="gm1",
            from_me=False,
            participant_jid="551199999999:3@s.whatsapp.net",
        ),
        True,
    )
    assert len(sync_calls) == 1
    assert len(sync_calls[0]) == 1
    assert _json.loads(sync_calls[0][0].index) == [
        "star",
        "120@g.us",
        "gm1",
        "0",
        "551199999999:3@s.whatsapp.net",
    ]
    star_mutation = sync_calls[0][0]
    assert star_mutation.operation == "set"
    assert star_mutation.value is not None
    assert star_mutation.value["starAction"]["starred"] is True


async def test_emits_delete_for_me_and_validates_participant() -> None:
    import json as _json

    sync_calls: list[list[WaAppStateMutationInput]] = []
    coordinator, _fake = _make_coordinator(
        WaMessageMemoryStore(), await _collect_sync(sync_calls)
    )
    await coordinator.delete_message_for_me(
        WaAppStateMessageKey(
            chat_jid="551100000000:9@s.whatsapp.net", id="m1", from_me=True
        ),
        WaDeleteMessageForMeOptions(delete_media=True, message_timestamp_ms=1_500),
    )
    assert len(sync_calls) == 1
    assert _json.loads(sync_calls[0][0].index) == [
        "deleteMessageForMe",
        "551100000000@s.whatsapp.net",
        "m1",
        "1",
        "0",
    ]
    delete_mutation = sync_calls[0][0]
    assert delete_mutation.operation == "set"
    assert delete_mutation.value is not None
    assert delete_mutation.value["deleteMessageForMeAction"]["deleteMedia"] is True
    assert delete_mutation.value["deleteMessageForMeAction"]["messageTimestamp"] == 1
    try:
        await coordinator.set_message_star(
            WaAppStateMessageKey(
                chat_jid="120@g.us", id="missing-participant", from_me=False
            ),
            False,
        )
    except ValueError as error:
        assert "participantJid is required" in str(error.args[0])
    else:
        raise AssertionError("expected ValueError")


async def test_emits_status_privacy_account_mutation() -> None:
    import json as _json

    sync_calls: list[list[WaAppStateMutationInput]] = []
    coordinator, _fake = _make_coordinator(
        WaMessageMemoryStore(), await _collect_sync(sync_calls)
    )
    await coordinator.set_status_privacy(
        WaSetStatusPrivacyInput(mode="CONTACTS", share_to_fb=True)
    )
    assert len(sync_calls) == 1
    assert len(sync_calls[0]) == 1
    mutation = sync_calls[0][0]
    assert mutation.collection == "regular_high"
    assert mutation.operation == "set"
    assert _json.loads(mutation.index) == ["status_privacy"]
    assert mutation.value is not None
    assert isinstance(mutation.value["statusPrivacy"]["mode"], int)
    assert mutation.value["statusPrivacy"]["shareToFb"] is True
    assert mutation.value["statusPrivacy"]["userJid"] == []


async def test_emits_user_status_mute_with_target_jid() -> None:
    import json as _json

    sync_calls: list[list[WaAppStateMutationInput]] = []
    coordinator, _fake = _make_coordinator(
        WaMessageMemoryStore(), await _collect_sync(sync_calls)
    )
    await coordinator.set_user_status_mute("5511000000000:3@s.whatsapp.net", True)
    assert len(sync_calls) == 1
    mutation = sync_calls[0][0]
    assert mutation.collection == "regular_high"
    assert _json.loads(mutation.index) == [
        "userStatusMute",
        "5511000000000@s.whatsapp.net",
    ]
    assert mutation.operation == "set"
    assert mutation.value is not None
    assert mutation.value["userStatusMuteAction"]["muted"] is True


async def test_emits_broadcast_list_set_remove_pair() -> None:
    import json as _json

    sync_calls: list[list[WaAppStateMutationInput]] = []
    coordinator, _fake = _make_coordinator(
        WaMessageMemoryStore(), await _collect_sync(sync_calls)
    )
    await coordinator.set_broadcast_list(
        WaSetBroadcastListInput(
            id="list-1",
            list_name="Friends",
            participants=[
                WaBroadcastListParticipant(lid_jid="a@lid", pn_jid="a@s.whatsapp.net"),
                WaBroadcastListParticipant(lid_jid="b@lid"),
            ],
            label_ids=["L1"],
        )
    )
    assert len(sync_calls) == 1
    set_mutation = sync_calls[0][0]
    assert set_mutation.collection == "regular"
    assert _json.loads(set_mutation.index) == [
        "business_broadcast_list",
        "list-1",
    ]
    assert set_mutation.operation == "set"
    assert set_mutation.value is not None
    action = set_mutation.value["businessBroadcastListAction"]
    assert action["listName"] == "Friends"
    assert len(action["participants"]) == 2
    assert action["participants"][0]["lidJid"] == "a@lid"
    assert action["participants"][0]["pnJid"] == "a@s.whatsapp.net"
    assert action["participants"][1]["lidJid"] == "b@lid"
    assert "pnJid" not in action["participants"][1]
    assert action["labelIds"] == ["L1"]
    await coordinator.remove_broadcast_list("list-1")
    assert len(sync_calls) == 2
    remove_mutation = sync_calls[1][0]
    assert remove_mutation.operation == "remove"
    assert _json.loads(remove_mutation.index) == [
        "business_broadcast_list",
        "list-1",
    ]


def test_routes_applied_push_name_to_sink() -> None:
    import json as _json

    names: list[str] = []

    async def _unused_sync(
        options: WaAppStateSyncOptions,
    ) -> WaAppStateSyncResult:
        raise AssertionError("sync not used in this test")

    coordinator, _fake = _make_coordinator(
        WaMessageMemoryStore(),
        _unused_sync,
        push_name_sink=names.append,
    )
    coordinator.emit_events_from_sync_result(
        WaAppStateSyncResult(
            collections=[
                WaAppStateCollectionSyncResult(
                    collection="critical_block",
                    state="success",
                    mutations=[
                        WaAppStateMutation(
                            collection="critical_block",
                            operation="set",
                            source="snapshot",
                            index=_json.dumps(["setting_pushName"]),
                            value={"pushNameSetting": {"name": "Maria"}},
                            version=1,
                            index_mac=b"",
                            value_mac=b"",
                            key_id=b"",
                            timestamp=1_000,
                        )
                    ],
                )
            ]
        )
    )
    assert names == ["Maria"]
