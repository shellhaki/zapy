"""Group metadata cache (mirrors ``src/client/messaging/group-metadata.ts``)."""

from __future__ import annotations

import asyncio
import math
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

from zapy._infra.log import Logger
from zapy._message.messaging import PromiseDedup, to_user_jid
from zapy._store.contracts.group_metadata import (
    WaGroupMetadataSnapshot,
    WaGroupMetadataStore,
)
from zapy._transport.types import BinaryNode
from zapy._util.primitives import to_error


@dataclass(frozen=True, slots=True)
class GroupMetadataQueryResult:
    """Fresh group metadata from the server query backing a cache refresh."""

    participants: Sequence[str] = ()
    ephemeral: int | None = None
    ephemeral_trigger: int | None = None


@dataclass(frozen=True, slots=True)
class GroupEphemeralSettings:
    """Disappearing-message settings a group reports, as sent on messages."""

    expiration_seconds: int = 0
    trigger: int | None = None


@dataclass(frozen=True, slots=True)
class WaGroupEventParticipant:
    """One group event participant in whichever addressing the stanza carries."""

    jid: str | None = None
    lid_jid: str | None = None
    phone_jid: str | None = None


@dataclass(frozen=True, slots=True)
class WaGroupEvent:
    """Structural view of ``WaGroupEvent`` (``src/client/types.ts``)."""

    action: str = ""
    group_jid: str | None = None
    context_group_jid: str | None = None
    author_jid: str | None = None
    participants: Sequence[WaGroupEventParticipant] = ()
    expiration_seconds: int | None = None
    mode: str | None = None
    raw_node: BinaryNode | None = None
    raw_action_node: BinaryNode | None = None


def _now_ms() -> int:
    return int(time.time() * 1_000)


class GroupMetadataCache:
    """Cached group participants plus disappearing-mode state with live updates."""

    def __init__(
        self,
        *,
        group_metadata_store: WaGroupMetadataStore,
        query_group_metadata: Callable[[str], Awaitable[GroupMetadataQueryResult]],
        logger: Logger,
    ) -> None:
        self._store = group_metadata_store
        self._query_group_metadata = query_group_metadata
        self._logger = logger
        self._dedup = PromiseDedup()
        self._pending_mutations: dict[str, asyncio.Task[None]] = {}

    async def resolve_participant_users(self, group_jid: str) -> Sequence[str]:
        """Cached participant users, refreshing from the server on a cold cache."""
        return await self._dedup.run(
            f"resolve:{group_jid}",
            lambda: self._resolve_participant_users_inner(group_jid),
        )

    async def _resolve_participant_users_inner(self, group_jid: str) -> Sequence[str]:
        pending = self._pending_mutations.get(group_jid)
        if pending is not None:
            try:
                await pending
            except Exception:  # noqa: BLE001 - a failed mutation must not block reads
                pass
        cached = await self._store.get_group_metadata(group_jid)
        if cached is not None and len(cached.participants) > 0:
            return self._sanitize_participant_users(cached.participants)
        return await self.refresh_participant_users(group_jid)

    async def refresh_participant_users(self, group_jid: str) -> Sequence[str]:
        """Re-query the server and overwrite the cached participant list."""
        return await self._dedup.run(
            f"refresh:{group_jid}",
            lambda: self._refresh_participant_users_inner(group_jid),
        )

    async def _refresh_participant_users_inner(self, group_jid: str) -> Sequence[str]:
        queried = await self._query_group_metadata(group_jid)
        participants = self._sanitize_participant_users(queried.participants)
        await self._store.upsert_group_metadata(
            WaGroupMetadataSnapshot(
                group_jid=group_jid,
                participants=participants,
                ephemeral=queried.ephemeral,
                ephemeral_trigger=queried.ephemeral_trigger,
                updated_at_ms=_now_ms(),
            )
        )
        return participants

    async def get_ephemeral(self, group_jid: str) -> int | None:
        """Cached disappearing-message expiration, or ``None`` when unset."""
        cached = await self._store.get_group_metadata(group_jid)
        if cached is None:
            return None
        return cached.ephemeral

    async def resolve_ephemeral_settings(
        self, group_jid: str
    ) -> GroupEphemeralSettings | None:
        """Expiration plus trigger in one read; refreshes a cold cache first."""
        cached = await self._store.get_group_metadata(group_jid)
        if cached is None:
            await self.refresh_participant_users(group_jid)
            cached = await self._store.get_group_metadata(group_jid)
        expiration_seconds = cached.ephemeral if cached is not None else None
        if expiration_seconds is None or expiration_seconds <= 0:
            return None
        trigger = cached.ephemeral_trigger if cached is not None else None
        return GroupEphemeralSettings(
            expiration_seconds=expiration_seconds, trigger=trigger
        )

    async def resolve_ephemeral(self, group_jid: str) -> int | None:
        """Cached disappearing-message expiration, refreshing a cold cache."""
        settings = await self.resolve_ephemeral_settings(group_jid)
        if settings is None:
            return None
        return settings.expiration_seconds

    def mutate_from_group_event(self, event: WaGroupEvent) -> asyncio.Task[None]:
        """Apply a group event to the cache, serialized per group JID.

        Starts synchronously (like the ``async`` oracle, which runs its prefix
        on call) and returns the task, so both ``await`` and fire-and-forget
        call styles apply the mutation.
        """
        group_jid = self._resolve_group_jid_for_group_cache_event(event)
        if group_jid is None:
            return asyncio.ensure_future(self._apply_group_event(event))
        previous = self._pending_mutations.get(group_jid)

        async def _run() -> None:
            if previous is not None:
                try:
                    await previous
                except Exception:  # noqa: BLE001 - prior failure must not block
                    pass
            await self._apply_group_event(event)

        current: asyncio.Task[None] = asyncio.ensure_future(_run())
        self._pending_mutations[group_jid] = current

        def _forget(task: asyncio.Task[None]) -> None:
            if self._pending_mutations.get(group_jid) is task:
                del self._pending_mutations[group_jid]

        current.add_done_callback(_forget)
        return current

    def _sanitize_participant_users(self, participants: Sequence[str]) -> list[str]:
        deduped: list[str] = []
        seen: set[str] = set()
        for participant in participants:
            if not participant or "@" not in participant:
                continue
            try:
                user_jid = to_user_jid(participant)
            except Exception as error:  # noqa: BLE001 - malformed JIDs are skipped
                converted = to_error(error)
                self._logger.trace(
                    "ignoring malformed participant jid",
                    {
                        "participant": participant,
                        "message": converted.args[0]
                        if converted.args
                        else str(converted),
                    },
                )
                continue
            if user_jid not in seen:
                seen.add(user_jid)
                deduped.append(user_jid)
        return deduped

    def _resolve_group_jid_for_group_cache_event(
        self, event: WaGroupEvent
    ) -> str | None:
        if event.action in ("linked_group_promote", "linked_group_demote"):
            return (
                event.context_group_jid
                if event.context_group_jid is not None
                else event.group_jid
            )
        return event.group_jid

    def _extract_participant_users_from_group_event(
        self, event: WaGroupEvent
    ) -> list[str]:
        candidates: list[str] = []
        for participant in event.participants:
            canonical = (
                participant.jid
                if participant.jid is not None
                else participant.lid_jid
                if participant.lid_jid is not None
                else participant.phone_jid
            )
            if canonical:
                candidates.append(canonical)
        return self._sanitize_participant_users(candidates)

    async def _apply_group_event(self, event: WaGroupEvent) -> None:
        group_jid = self._resolve_group_jid_for_group_cache_event(event)
        if not group_jid:
            return

        if event.action == "delete":
            await self._store.delete_group_metadata(group_jid)
            return

        if event.action == "ephemeral":
            cached = await self._store.get_group_metadata(group_jid)
            if cached is None:
                return
            next_ephemeral = event.expiration_seconds
            next_trigger = cached.ephemeral_trigger
            if event.mode is not None:
                try:
                    parsed_trigger = float(event.mode)
                except (TypeError, ValueError):
                    pass
                else:
                    if math.isfinite(parsed_trigger):
                        next_trigger = int(parsed_trigger)
            if (
                cached.ephemeral == next_ephemeral
                and cached.ephemeral_trigger == next_trigger
            ):
                return
            await self._store.upsert_group_metadata(
                WaGroupMetadataSnapshot(
                    group_jid=group_jid,
                    participants=list(cached.participants),
                    ephemeral=next_ephemeral,
                    ephemeral_trigger=next_trigger,
                    updated_at_ms=_now_ms(),
                )
            )
            return

        participant_users = self._extract_participant_users_from_group_event(event)
        if event.action == "create":
            if len(participant_users) == 0:
                return
            existing = await self._store.get_group_metadata(group_jid)
            await self._store.upsert_group_metadata(
                WaGroupMetadataSnapshot(
                    group_jid=group_jid,
                    participants=participant_users,
                    ephemeral=existing.ephemeral if existing is not None else None,
                    ephemeral_trigger=existing.ephemeral_trigger
                    if existing is not None
                    else None,
                    updated_at_ms=_now_ms(),
                )
            )
            return

        cached = await self._store.get_group_metadata(group_jid)
        if cached is None or len(cached.participants) == 0:
            return

        cached_participants = self._sanitize_participant_users(cached.participants)
        if len(cached_participants) == 0:
            return

        if event.action in (
            "add",
            "promote",
            "demote",
            "linked_group_promote",
            "linked_group_demote",
        ):
            await self._merge_participant_users_into_cache(
                group_jid, cached_participants, participant_users
            )
            return

        if event.action == "remove":
            await self._remove_participant_users_from_cache(
                group_jid, cached, cached_participants, participant_users
            )
            return

        if event.action == "modify":
            author_users = (
                self._sanitize_participant_users([event.author_jid])
                if event.author_jid is not None
                else []
            )
            await self._replace_participant_users_in_cache(
                group_jid, cached, cached_participants, author_users, participant_users
            )

    async def _merge_participant_users_into_cache(
        self,
        group_jid: str,
        cached_participants: Sequence[str],
        participants_to_add: Sequence[str],
    ) -> None:
        if len(participants_to_add) == 0:
            return
        next_participants = list(cached_participants)
        existing = set(cached_participants)
        for participant in participants_to_add:
            if participant in existing:
                continue
            existing.add(participant)
            next_participants.append(participant)
        if len(next_participants) == len(cached_participants):
            return
        cached = await self._store.get_group_metadata(group_jid)
        await self._store.upsert_group_metadata(
            WaGroupMetadataSnapshot(
                group_jid=group_jid,
                participants=next_participants,
                ephemeral=cached.ephemeral if cached is not None else None,
                ephemeral_trigger=cached.ephemeral_trigger
                if cached is not None
                else None,
                updated_at_ms=_now_ms(),
            )
        )

    async def _remove_participant_users_from_cache(
        self,
        group_jid: str,
        cached: WaGroupMetadataSnapshot,
        cached_participants: Sequence[str],
        participants_to_remove: Sequence[str],
    ) -> None:
        if len(participants_to_remove) == 0:
            return
        removed = set(participants_to_remove)
        next_participants = [
            participant
            for participant in cached_participants
            if participant not in removed
        ]
        if len(next_participants) == len(cached_participants):
            return
        if len(next_participants) == 0:
            await self._store.delete_group_metadata(group_jid)
            return
        await self._store.upsert_group_metadata(
            WaGroupMetadataSnapshot(
                group_jid=group_jid,
                participants=next_participants,
                ephemeral=cached.ephemeral,
                ephemeral_trigger=cached.ephemeral_trigger,
                updated_at_ms=_now_ms(),
            )
        )

    async def _replace_participant_users_in_cache(
        self,
        group_jid: str,
        cached: WaGroupMetadataSnapshot,
        cached_participants: Sequence[str],
        participants_to_replace: Sequence[str],
        replacement_participants: Sequence[str],
    ) -> None:
        to_replace = set(participants_to_replace)
        next_participants = [
            participant
            for participant in cached_participants
            if participant not in to_replace
        ]
        existing = set(next_participants)
        for participant in replacement_participants:
            if participant in existing:
                continue
            existing.add(participant)
            next_participants.append(participant)
        if list(cached_participants) == next_participants:
            return
        if len(next_participants) == 0:
            await self._store.delete_group_metadata(group_jid)
            return
        await self._store.upsert_group_metadata(
            WaGroupMetadataSnapshot(
                group_jid=group_jid,
                participants=next_participants,
                ephemeral=cached.ephemeral,
                ephemeral_trigger=cached.ephemeral_trigger,
                updated_at_ms=_now_ms(),
            )
        )


def create_group_metadata_cache(
    *,
    group_metadata_store: WaGroupMetadataStore,
    query_group_metadata: Callable[[str], Awaitable[GroupMetadataQueryResult]],
    logger: Logger,
) -> GroupMetadataCache:
    """Build a :class:`GroupMetadataCache` from its store and query hooks."""
    return GroupMetadataCache(
        group_metadata_store=group_metadata_store,
        query_group_metadata=query_group_metadata,
        logger=logger,
    )


__all__ = [
    "GroupEphemeralSettings",
    "GroupMetadataCache",
    "GroupMetadataQueryResult",
    "WaGroupEvent",
    "WaGroupEventParticipant",
    "create_group_metadata_cache",
]
