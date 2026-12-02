"""Privacy coordinator tests (mirrors privacy-coordinator.test.ts)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import Any

# NOTE: the store import stays first — importing `zapy._auth.types` before
# any `zapy._store` module trips a pre-existing store/auth/signal cycle.
from zapy._store.contracts.contact import WaStoredContactRecord
from zapy._store.memory.contact import WaContactMemoryStore
from zapy._client.coordinators.privacy import (
    WaPrivacyAccountSyncResult,
    WaPrivacyCoordinator,
    WaPrivacyDisallowedListInput,
    WaPrivacyListEntry,
    WaPrivacyListResult,
    create_privacy_coordinator,
)
from zapy._infra.log import create_noop_logger
from zapy._signal.api.device_sync import SignalUserJidPair
from zapy._transport.types import BinaryNode


def _iq_result(content: list[BinaryNode] | None = None) -> BinaryNode:
    return BinaryNode(tag="iq", attrs={"type": "result"}, content=content)


async def _default_resolve(user_jid: str) -> SignalUserJidPair:
    if user_jid.endswith("@lid"):
        return SignalUserJidPair(lid_jid=user_jid, pn_jid=None)
    return SignalUserJidPair(lid_jid=None, pn_jid=user_jid)


def _make_coordinator(
    query: Callable[..., Awaitable[BinaryNode]],
    resolve: Callable[[str], Awaitable[SignalUserJidPair]] | None = None,
    self_lid: str | None = None,
    emit_privacy: Callable[[WaPrivacyAccountSyncResult], None] | None = None,
) -> WaPrivacyCoordinator:
    return create_privacy_coordinator(
        logger=create_noop_logger(),
        query_with_context=query,
        resolve_user_jid_pair=resolve or _default_resolve,
        get_self_lid=lambda: self_lid,
        emit_privacy=emit_privacy or (lambda _event: None),
        contact_store=WaContactMemoryStore(),
        is_username_privacy_list_identifier_enabled=lambda: True,
    )


async def test_parses_settings_and_ignores_unknown_categories() -> None:
    calls: list[tuple[str, BinaryNode, Any]] = []

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        calls.append((context, node, context_data))
        return _iq_result(
            [
                BinaryNode(
                    tag="privacy",
                    attrs={},
                    content=[
                        BinaryNode(
                            tag="category",
                            attrs={"name": "readreceipts", "value": "all"},
                        ),
                        BinaryNode(
                            tag="category",
                            attrs={"name": "last", "value": "contacts"},
                        ),
                        BinaryNode(
                            tag="category",
                            attrs={"name": "calladd", "value": "known"},
                        ),
                        BinaryNode(
                            tag="category",
                            attrs={"name": "defense", "value": "on_standard"},
                        ),
                        BinaryNode(
                            tag="category",
                            attrs={"name": "groupadd", "value": "error"},
                        ),
                        BinaryNode(
                            tag="category",
                            attrs={"name": "messages", "value": "known"},
                        ),
                        BinaryNode(
                            tag="category", attrs={"name": "stickers", "value": "all"}
                        ),
                    ],
                )
            ]
        )

    coordinator = _make_coordinator(_query)
    settings = await coordinator.get_privacy_settings()
    assert settings == {
        "readReceipts": "all",
        "lastSeen": "contacts",
        "callAdd": "known",
        "defenseMode": "on_standard",
    }
    assert len(calls) == 1
    assert calls[0][0] == "privacy.getSettings"
    assert calls[0][1].attrs["type"] == "get"
    assert calls[0][1].attrs["xmlns"] == "privacy"


async def test_maps_setting_category_for_set_and_list_queries() -> None:
    calls: list[tuple[str, BinaryNode, Any]] = []

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        calls.append((context, node, context_data))
        if context == "privacy.getDisallowedList":
            return _iq_result(
                [
                    BinaryNode(
                        tag="privacy",
                        attrs={},
                        content=[
                            BinaryNode(
                                tag="list",
                                attrs={"dhash": "dhash-1"},
                                content=[
                                    BinaryNode(
                                        tag="user",
                                        attrs={"jid": "a@s.whatsapp.net"},
                                    ),
                                    BinaryNode(
                                        tag="user",
                                        attrs={"jid": "b@s.whatsapp.net"},
                                    ),
                                    BinaryNode(tag="user", attrs={}),
                                ],
                            )
                        ],
                    )
                ]
            )
        return _iq_result()

    coordinator = _make_coordinator(_query)
    await coordinator.set_privacy_setting("readReceipts", "none")
    disallowed = await coordinator.get_disallowed_list("about")
    assert disallowed == WaPrivacyListResult(
        jids=["a@s.whatsapp.net", "b@s.whatsapp.net"],
        entries=[
            WaPrivacyListEntry(jid="a@s.whatsapp.net"),
            WaPrivacyListEntry(jid="b@s.whatsapp.net"),
        ],
        dhash="dhash-1",
    )
    assert len(calls) == 2
    assert calls[0][0] == "privacy.setSetting"
    assert calls[0][2] == {"category": "readreceipts", "value": "none"}
    assert isinstance(calls[0][1].content, list)
    privacy_node = calls[0][1].content[0]
    assert privacy_node.tag == "privacy"
    assert isinstance(privacy_node.content, list)
    assert privacy_node.content[0].attrs["name"] == "readreceipts"
    assert privacy_node.content[0].attrs["value"] == "none"
    assert calls[1][0] == "privacy.getDisallowedList"
    assert calls[1][2] == {"category": "status"}
    assert isinstance(calls[1][1].content, list)
    envelope = calls[1][1].content[0]
    assert isinstance(envelope.content, list)
    assert envelope.content[0].attrs["name"] == "status"
    assert envelope.content[0].attrs["value"] == "contact_blacklist"


async def test_parses_blocklist_and_sends_block_unblock() -> None:
    calls: list[tuple[str, BinaryNode, Any]] = []

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        calls.append((context, node, context_data))
        if context == "privacy.getBlocklist":
            return _iq_result(
                [
                    BinaryNode(
                        tag="list",
                        attrs={"dhash": "block-hash"},
                        content=[
                            BinaryNode(tag="item", attrs={"jid": "x@s.whatsapp.net"}),
                            BinaryNode(tag="item", attrs={"jid": "y@s.whatsapp.net"}),
                            BinaryNode(tag="item", attrs={}),
                        ],
                    )
                ]
            )
        return _iq_result()

    coordinator = _make_coordinator(_query)
    blocklist = await coordinator.get_blocklist()
    await coordinator.block_user("123@s.whatsapp.net")
    await coordinator.unblock_user("123@s.whatsapp.net")
    assert blocklist == WaPrivacyListResult(
        jids=["x@s.whatsapp.net", "y@s.whatsapp.net"],
        entries=[
            WaPrivacyListEntry(jid="x@s.whatsapp.net"),
            WaPrivacyListEntry(jid="y@s.whatsapp.net"),
        ],
        dhash="block-hash",
    )
    assert len(calls) == 3
    assert calls[0][0] == "privacy.getBlocklist"
    assert calls[1][0] == "privacy.blockUser"
    assert calls[1][2] == {"jid": "123@s.whatsapp.net"}
    assert isinstance(calls[1][1].content, list)
    assert calls[1][1].content[0].attrs == {
        "action": "block",
        "jid": "123@s.whatsapp.net",
    }
    assert calls[2][0] == "privacy.unblockUser"
    assert isinstance(calls[2][1].content, list)
    assert calls[2][1].content[0].attrs == {
        "jid": "123@s.whatsapp.net",
        "action": "unblock",
    }


async def test_declares_lid_addressing_on_disallowed_list_reads() -> None:
    envelopes: list[dict[str, str]] = []

    async def _query(node_holder: tuple[str, BinaryNode]) -> BinaryNode:
        _context, node = node_holder
        assert isinstance(node.content, list)
        envelopes.append(node.content[0].attrs)
        return _iq_result()

    async def _query2(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        return await _query((context, node))

    migrated = _make_coordinator(_query2, self_lid="50062877036657:34@lid")
    await migrated.get_disallowed_list("lastSeen")
    plain = _make_coordinator(_query2)
    await plain.get_disallowed_list("lastSeen")
    assert envelopes[0].get("addressing_mode") == "lid"
    assert "addressing_mode" not in envelopes[1]


async def test_refresh_returns_settings_plus_reported_lists() -> None:
    contexts: list[str] = []
    categories: list[str] = []

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        contexts.append(context)
        if context == "privacy.getSettings":
            return _iq_result(
                [
                    BinaryNode(
                        tag="privacy",
                        attrs={},
                        content=[
                            BinaryNode(
                                tag="category",
                                attrs={"name": "pix", "value": "contacts"},
                            )
                        ],
                    )
                ]
            )
        context_data = context_data or {}
        category = str(context_data.get("category"))
        categories.append(category)
        if category != "last":
            return _iq_result([BinaryNode(tag="privacy", attrs={})])
        return _iq_result(
            [
                BinaryNode(
                    tag="privacy",
                    attrs={},
                    content=[
                        BinaryNode(
                            tag="list",
                            attrs={"dhash": "list-hash"},
                            content=[
                                BinaryNode(
                                    tag="user",
                                    attrs={"jid": "a@s.whatsapp.net"},
                                )
                            ],
                        )
                    ],
                )
            ]
        )

    coordinator = _make_coordinator(_query, self_lid="1@lid")
    result = await coordinator.refresh_from_account_sync()
    assert result.settings == {"pix": "contacts"}
    assert len(result.disallowed_lists) == 1
    update = result.disallowed_lists[0]
    assert update.setting == "lastSeen"
    assert update.jids == ["a@s.whatsapp.net"]
    assert update.entries == [WaPrivacyListEntry(jid="a@s.whatsapp.net")]
    assert update.dhash == "list-hash"
    assert sorted(categories) == sorted(["status", "groupadd", "last", "profile"])
    assert contexts.count("privacy.getSettings") == 1


async def test_debounces_scheduled_refreshes_and_drops_them_on_stop() -> None:
    emitted: list[WaPrivacyAccountSyncResult] = []
    settings_queries = 0

    def _make() -> WaPrivacyCoordinator:
        async def _query(
            context: str,
            node: BinaryNode,
            timeout_ms: float | None = None,
            context_data: dict[str, Any] | None = None,
        ) -> BinaryNode:
            nonlocal settings_queries
            if context == "privacy.getSettings":
                settings_queries += 1
            return _iq_result([BinaryNode(tag="privacy", attrs={})])

        return _make_coordinator(
            _query, self_lid="1@lid", emit_privacy=lambda event: emitted.append(event)
        )

    debounced = _make()
    debounced.schedule_account_sync_refresh()
    debounced.schedule_account_sync_refresh()
    debounced.schedule_account_sync_refresh()
    assert settings_queries == 0
    await asyncio.sleep(1.25)
    assert settings_queries == 1
    assert len(emitted) == 1

    stopped = _make()
    stopped.schedule_account_sync_refresh()
    stopped.stop_account_sync_refresh()
    await asyncio.sleep(1.25)
    assert settings_queries == 1
    assert len(emitted) == 1


async def test_refetches_for_notification_landing_mid_refresh() -> None:
    emitted: list[str] = []
    release = asyncio.Event()
    settings_queries = 0
    current_value = "contacts"

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        nonlocal settings_queries
        if context != "privacy.getSettings":
            return _iq_result([BinaryNode(tag="privacy", attrs={})])
        settings_queries += 1
        value = current_value
        if settings_queries == 1:
            await release.wait()
        return _iq_result(
            [
                BinaryNode(
                    tag="privacy",
                    attrs={},
                    content=[
                        BinaryNode(
                            tag="category",
                            attrs={"name": "last", "value": value},
                        )
                    ],
                )
            ]
        )

    coordinator = _make_coordinator(
        _query,
        self_lid="1@lid",
        emit_privacy=lambda event: emitted.append(str(event.settings.get("lastSeen"))),
    )
    direct = asyncio.ensure_future(coordinator.refresh_from_account_sync())
    await asyncio.sleep(0.05)
    current_value = "none"
    coordinator.schedule_account_sync_refresh()
    await asyncio.sleep(1.15)
    assert settings_queries == 1
    release.set()
    await direct
    await asyncio.sleep(0.25)
    assert settings_queries == 2
    assert emitted == ["contacts", "none"]


async def test_deduplicates_refresh_overlapping_in_flight_one() -> None:
    release = asyncio.Event()
    settings_queries = 0
    emits = 0

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        nonlocal settings_queries
        if context == "privacy.getSettings":
            settings_queries += 1
            await release.wait()
        return _iq_result([BinaryNode(tag="privacy", attrs={})])

    def _emit(_event: WaPrivacyAccountSyncResult) -> None:
        nonlocal emits
        emits += 1

    coordinator = _make_coordinator(_query, self_lid="1@lid", emit_privacy=_emit)
    coordinator.schedule_account_sync_refresh()
    await asyncio.sleep(1.15)
    assert settings_queries == 1
    direct = asyncio.ensure_future(coordinator.refresh_from_account_sync())
    await asyncio.sleep(0.1)
    assert settings_queries == 1
    release.set()
    await direct
    await asyncio.sleep(0.1)
    assert settings_queries == 1
    assert emits == 1


async def test_retries_disallowed_list_write_once_on_stale_dhash() -> None:
    calls: list[tuple[str, BinaryNode]] = []
    dhash = "stale-hash"
    writes = 0

    async def _resolve(_jid: str) -> SignalUserJidPair:
        return SignalUserJidPair(lid_jid="999@lid", pn_jid="5511@s.whatsapp.net")

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        nonlocal dhash, writes
        calls.append((context, node))
        if context == "privacy.getDisallowedList":
            return _iq_result(
                [
                    BinaryNode(
                        tag="privacy",
                        attrs={},
                        content=[BinaryNode(tag="list", attrs={"dhash": dhash})],
                    )
                ]
            )
        writes += 1
        if writes == 1:
            dhash = "fresh-hash"
            return BinaryNode(
                tag="iq",
                attrs={"type": "error"},
                content=[
                    BinaryNode(tag="error", attrs={"code": "409", "text": "conflict"})
                ],
            )
        return _iq_result(
            [
                BinaryNode(
                    tag="privacy",
                    attrs={},
                    content=[
                        BinaryNode(
                            tag="category",
                            attrs={
                                "name": "last",
                                "value": "contact_blacklist",
                                "dhash": "new-hash",
                            },
                        )
                    ],
                )
            ]
        )

    coordinator = _make_coordinator(_query, resolve=_resolve, self_lid="1@lid")
    result = await coordinator.set_disallowed_list(
        "lastSeen", WaPrivacyDisallowedListInput(add=["5511@s.whatsapp.net"])
    )
    assert result == "new-hash"
    assert [context for context, _node in calls] == [
        "privacy.getDisallowedList",
        "privacy.setDisallowedList",
        "privacy.getDisallowedList",
        "privacy.setDisallowedList",
    ]

    def _category_of(index: int) -> BinaryNode:
        node = calls[index][1]
        assert isinstance(node.content, list)
        assert isinstance(node.content[0].content, list)
        return node.content[0].content[0]

    assert _category_of(1).attrs["dhash"] == "stale-hash"
    assert _category_of(3).attrs["dhash"] == "fresh-hash"
    users = _category_of(3).content
    assert isinstance(users, list)
    assert users[0].attrs == {
        "action": "add",
        "jid": "999@lid",
        "pn_jid": "5511@s.whatsapp.net",
    }


async def test_rejects_empty_disallowed_list_write() -> None:
    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        raise AssertionError("must not query for an empty mutation")

    coordinator = _make_coordinator(_query)
    try:
        await coordinator.set_disallowed_list(
            "lastSeen", WaPrivacyDisallowedListInput()
        )
    except ValueError as error:
        assert "at least one add/remove entry" in str(error.args[0])
    else:
        raise AssertionError("expected ValueError")


async def test_resolves_lid_addressing_for_block_unblock() -> None:
    calls: list[tuple[str, BinaryNode]] = []

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        calls.append((context, node))
        return _iq_result()

    def _item_attrs(index: int) -> dict[str, str]:
        content = calls[index][1].content
        assert isinstance(content, list)
        return content[0].attrs

    async def _migrated_resolve(_jid: str) -> SignalUserJidPair:
        return SignalUserJidPair(lid_jid="999@lid", pn_jid="123@s.whatsapp.net")

    migrated = _make_coordinator(_query, resolve=_migrated_resolve)
    await migrated.block_user("123@s.whatsapp.net")
    await migrated.unblock_user("123")
    assert _item_attrs(0) == {
        "action": "block",
        "jid": "999@lid",
        "pn_jid": "123@s.whatsapp.net",
    }
    assert _item_attrs(1) == {"jid": "999@lid", "action": "unblock"}

    await _make_coordinator(_query).block_user("999@lid")
    assert _item_attrs(2) == {
        "action": "block",
        "jid": "999@lid",
        "unknown_identifier": "true",
    }

    async def _corrected_resolve(_jid: str) -> SignalUserJidPair:
        return SignalUserJidPair(
            lid_jid="888@lid", pn_jid="5511987654321@s.whatsapp.net"
        )

    await _make_coordinator(_query, resolve=_corrected_resolve).block_user(
        "551187654321"
    )
    assert _item_attrs(3) == {
        "action": "block",
        "jid": "888@lid",
        "pn_jid": "5511987654321@s.whatsapp.net",
    }

    async def _rejecting_resolve(_jid: str) -> SignalUserJidPair:
        raise AssertionError("resolver must not run for non-user jids")

    try:
        await _make_coordinator(_query, resolve=_rejecting_resolve).block_user(
            "123-456@g.us"
        )
    except ValueError as error:
        assert "blocklist target must be a user jid" in str(error.args[0])
    else:
        raise AssertionError("expected ValueError")


async def test_username_identifier_gated_by_ab_prop() -> None:
    contact_store = WaContactMemoryStore()
    await contact_store.upsert(
        WaStoredContactRecord(
            jid="88880000@lid",
            last_updated_ms=int(time.time() * 1000),
            username="joao",
        )
    )

    async def _resolve(_jid: str) -> SignalUserJidPair:
        return SignalUserJidPair(lid_jid="88880000@lid", pn_jid=None)

    async def _run_with_gate(enabled: bool) -> BinaryNode:
        nodes: list[BinaryNode] = []

        async def _query(
            context: str,
            node: BinaryNode,
            timeout_ms: float | None = None,
            context_data: dict[str, Any] | None = None,
        ) -> BinaryNode:
            nodes.append(node)
            return _iq_result()

        coordinator = create_privacy_coordinator(
            logger=create_noop_logger(),
            query_with_context=_query,
            resolve_user_jid_pair=_resolve,
            get_self_lid=lambda: "99990000@lid",
            emit_privacy=lambda _event: None,
            contact_store=contact_store,
            is_username_privacy_list_identifier_enabled=lambda: enabled,
        )
        await coordinator.set_disallowed_list(
            "lastSeen", WaPrivacyDisallowedListInput(add=["88880000@lid"])
        )
        assert isinstance(nodes[1].content, list)
        privacy_node = nodes[1].content[0].content
        assert isinstance(privacy_node, list)
        category_content = privacy_node[0].content
        assert isinstance(category_content, list)
        return category_content[0]

    assert (await _run_with_gate(True)).attrs.get("username") == "joao"
    gated = await _run_with_gate(False)
    assert gated.attrs.get("username") is None
    assert gated.attrs.get("jid") == "88880000@lid"
