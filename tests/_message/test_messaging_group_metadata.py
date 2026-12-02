"""Port of the group-metadata sections of ``messaging.test.ts``."""

from __future__ import annotations

from collections.abc import Sequence

from zapy._infra.log import create_noop_logger
from zapy._message.messaging.group_metadata import (
    GroupMetadataQueryResult,
    WaGroupEvent,
    WaGroupEventParticipant,
    create_group_metadata_cache,
)
from zapy._store.memory.group_metadata import WaGroupMetadataMemoryStore

_LOGGER = create_noop_logger()


def _group_event(
    *,
    action: str,
    group_jid: str | None = None,
    context_group_jid: str | None = None,
    author_jid: str | None = None,
    participants: Sequence[str | WaGroupEventParticipant] | None = None,
    expiration_seconds: int | None = None,
    mode: str | None = None,
) -> WaGroupEvent:
    resolved: list[WaGroupEventParticipant] = []
    for participant in participants or ():
        if isinstance(participant, str):
            resolved.append(WaGroupEventParticipant(jid=participant))
        else:
            resolved.append(participant)
    return WaGroupEvent(
        action=action,
        group_jid=group_jid,
        context_group_jid=context_group_jid,
        author_jid=author_jid,
        participants=resolved,
        expiration_seconds=expiration_seconds,
        mode=mode,
    )


async def test_cache_mutates_membership_from_events() -> None:
    store = WaGroupMetadataMemoryStore(60_000)
    try:
        cache = create_group_metadata_cache(
            group_metadata_store=store,
            query_group_metadata=lambda _jid: _query([]),
            logger=_LOGGER,
        )
        await cache.mutate_from_group_event(
            _group_event(
                action="create",
                group_jid="120@g.us",
                participants=[
                    "551100000000@s.whatsapp.net",
                    "551199999999:3@s.whatsapp.net",
                ],
            )
        )
        await cache.mutate_from_group_event(
            _group_event(
                action="add",
                group_jid="120@g.us",
                participants=["552200000000@s.whatsapp.net"],
            )
        )
        await cache.mutate_from_group_event(
            _group_event(
                action="remove",
                group_jid="120@g.us",
                participants=["551199999999@s.whatsapp.net"],
            )
        )
        cached = await store.get_group_metadata("120@g.us")
        assert cached is not None
        assert list(cached.participants) == [
            "551100000000@s.whatsapp.net",
            "552200000000@s.whatsapp.net",
        ]
    finally:
        await store.destroy()


async def test_cache_add_stores_only_canonical_lid_participant() -> None:
    store = WaGroupMetadataMemoryStore(60_000)
    try:
        cache = create_group_metadata_cache(
            group_metadata_store=store,
            query_group_metadata=lambda _jid: _query([]),
            logger=_LOGGER,
        )
        await cache.mutate_from_group_event(
            _group_event(
                action="create",
                group_jid="120@g.us",
                participants=["108869518913624@lid"],
            )
        )
        await cache.mutate_from_group_event(
            _group_event(
                action="add",
                group_jid="120@g.us",
                participants=[
                    WaGroupEventParticipant(
                        jid="75935072161893@lid",
                        phone_jid="554796129545@s.whatsapp.net",
                    )
                ],
            )
        )
        cached = await store.get_group_metadata("120@g.us")
        assert cached is not None
        assert list(cached.participants) == [
            "108869518913624@lid",
            "75935072161893@lid",
        ]
    finally:
        await store.destroy()


async def test_cache_resolve_awaits_in_flight_mutation() -> None:
    store = WaGroupMetadataMemoryStore(60_000)
    try:
        cache = create_group_metadata_cache(
            group_metadata_store=store,
            query_group_metadata=lambda _jid: _query([]),
            logger=_LOGGER,
        )
        await cache.mutate_from_group_event(
            _group_event(
                action="create",
                group_jid="120@g.us",
                participants=["551100000000@s.whatsapp.net"],
            )
        )
        join_mutation = cache.mutate_from_group_event(
            _group_event(
                action="add",
                group_jid="120@g.us",
                participants=["552200000000@s.whatsapp.net"],
            )
        )
        resolved = await cache.resolve_participant_users("120@g.us")
        await join_mutation
        assert list(resolved) == [
            "551100000000@s.whatsapp.net",
            "552200000000@s.whatsapp.net",
        ]
    finally:
        await store.destroy()


async def test_cache_stores_and_updates_ephemeral_from_events() -> None:
    store = WaGroupMetadataMemoryStore(60_000)
    try:
        cache = create_group_metadata_cache(
            group_metadata_store=store,
            query_group_metadata=lambda _jid: _query(
                ["551100000000@s.whatsapp.net"], ephemeral=86_400
            ),
            logger=_LOGGER,
        )
        initial = await cache.resolve_participant_users("120@g.us")
        assert list(initial) == ["551100000000@s.whatsapp.net"]
        assert await cache.get_ephemeral("120@g.us") == 86_400

        await cache.mutate_from_group_event(
            _group_event(
                action="ephemeral", group_jid="120@g.us", expiration_seconds=7_776_000
            )
        )
        assert await cache.get_ephemeral("120@g.us") == 7_776_000

        await cache.mutate_from_group_event(
            _group_event(action="ephemeral", group_jid="120@g.us", expiration_seconds=0)
        )
        assert await cache.get_ephemeral("120@g.us") == 0
    finally:
        await store.destroy()


async def test_cache_ignores_ephemeral_events_for_uncached_groups() -> None:
    store = WaGroupMetadataMemoryStore(60_000)
    try:
        cache = create_group_metadata_cache(
            group_metadata_store=store,
            query_group_metadata=lambda _jid: _query([]),
            logger=_LOGGER,
        )
        await cache.mutate_from_group_event(
            _group_event(
                action="ephemeral", group_jid="120@g.us", expiration_seconds=86_400
            )
        )
        assert await cache.get_ephemeral("120@g.us") is None
        assert await store.get_group_metadata("120@g.us") is None
    finally:
        await store.destroy()


async def test_cache_resolve_ephemeral_refreshes_on_cold_cache() -> None:
    store = WaGroupMetadataMemoryStore(60_000)
    calls = {"count": 0}

    async def query(_jid: str) -> GroupMetadataQueryResult:
        calls["count"] += 1
        return GroupMetadataQueryResult(
            participants=["551100000000@s.whatsapp.net"], ephemeral=86_400
        )

    try:
        cache = create_group_metadata_cache(
            group_metadata_store=store,
            query_group_metadata=query,
            logger=_LOGGER,
        )
        assert await cache.get_ephemeral("120@g.us") is None
        assert calls["count"] == 0
        assert await cache.resolve_ephemeral("120@g.us") == 86_400
        assert calls["count"] == 1
        assert await cache.resolve_ephemeral("120@g.us") == 86_400
        assert calls["count"] == 1
    finally:
        await store.destroy()


async def test_cache_create_event_preserves_cached_ephemeral() -> None:
    store = WaGroupMetadataMemoryStore(60_000)
    try:
        cache = create_group_metadata_cache(
            group_metadata_store=store,
            query_group_metadata=lambda _jid: _query(
                ["551100000000@s.whatsapp.net"], ephemeral=86_400
            ),
            logger=_LOGGER,
        )
        await cache.resolve_participant_users("120@g.us")
        assert await cache.get_ephemeral("120@g.us") == 86_400

        await cache.mutate_from_group_event(
            _group_event(
                action="create",
                group_jid="120@g.us",
                participants=["552200000000@s.whatsapp.net"],
            )
        )
        after = await store.get_group_metadata("120@g.us")
        assert after is not None
        assert after.ephemeral == 86_400
        assert list(after.participants) == ["552200000000@s.whatsapp.net"]
    finally:
        await store.destroy()


async def _query(
    participants: Sequence[str], ephemeral: int | None = None
) -> GroupMetadataQueryResult:
    return GroupMetadataQueryResult(
        participants=list(participants), ephemeral=ephemeral
    )
