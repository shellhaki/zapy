"""Disappearing-message setting persistence (mirrors ephemeral-setting.ts)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from typing import Any

from zapy._infra.log import Logger
from zapy._message.context_info import pick_incoming_ephemeral_setting_timestamp
from zapy._message.encode.content import MessageDict
from zapy._message.primitives.incoming import (
    WaIncomingMessageEvent,
    is_group_jid,
)
from zapy._store.contracts.chat_metadata import (
    WaChatMetadataSnapshot,
    WaChatMetadataStore,
)
from zapy._util.primitives import to_error

_MILLIS_THRESHOLD: int = 10_000_000_000


def normalize_ephemeral_setting_seconds(value: int | float) -> int:
    """Normalize a ms-or-s timestamp to seconds (mirrors the TS helper)."""
    return int(value // 1000) if value > _MILLIS_THRESHOLD else int(value)


def _long_to_number(value: Any) -> int | float | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        try:
            return int(value, 10)
        except ValueError:
            return None
    number = getattr(value, "to_number", None)
    if callable(number):
        try:
            result = number()
        except (TypeError, ValueError):
            return None
        if isinstance(result, (int, float)) and not isinstance(result, bool):
            return result
        return None
    return None


@dataclass(frozen=True, slots=True)
class WaPersistIncomingEphemeralSettingOptions:
    """Inputs for ``persist_incoming_ephemeral_setting``."""

    logger: Logger
    write_behind: Any
    event: WaIncomingMessageEvent
    protocol_message: MessageDict
    chat_metadata_store: WaChatMetadataStore


def persist_incoming_ephemeral_setting(
    options: WaPersistIncomingEphemeralSettingOptions,
) -> None:
    """Persist a 1:1 ``EPHEMERAL_SETTING`` protocol message (mirrors the TS fn).

    Groups are skipped — their timer comes from group notifications, not
    protocol messages. The thread write is synchronous; the chat-metadata
    write is scheduled on the running loop when there is one.
    """
    logger = options.logger
    write_behind = options.write_behind
    event = options.event
    protocol_message = options.protocol_message
    key = event.key
    chat_jid = key.remote_jid if key is not None else ""
    if not chat_jid or (key is not None and key.is_group) or is_group_jid(chat_jid):
        return

    expiration = protocol_message.get("ephemeralExpiration", 0) or 0
    raw_timestamp = _long_to_number(protocol_message.get("ephemeralSettingTimestamp"))
    if raw_timestamp is None:
        raw_timestamp = (
            event.timestamp_seconds if event.timestamp_seconds is not None else None
        )
    setting_timestamp = (
        None
        if raw_timestamp is None
        else normalize_ephemeral_setting_seconds(raw_timestamp)
    )

    async def _store() -> None:
        try:
            await options.chat_metadata_store.upsert_chat_metadata(
                WaChatMetadataSnapshot(
                    chat_jid=chat_jid,
                    ephemeral_expiration=int(expiration),
                    ephemeral_setting_timestamp=setting_timestamp,
                    updated_at_ms=int(time.time() * 1000),
                )
            )
        except Exception as error:
            logger.debug(
                "failed to cache incoming ephemeral setting",
                {"jid": chat_jid, "message": str(to_error(error))},
            )

    _spawn(_store())

    try:
        from zapy._store.contracts.thread import WaStoredThreadRecord

        write_behind.persist_thread(
            WaStoredThreadRecord(
                jid=chat_jid,
                ephemeral_expiration=int(expiration),
                ephemeral_setting_timestamp=setting_timestamp,
            )
        )
    except Exception as error:
        logger.warn(
            "failed to persist incoming ephemeral setting",
            {
                "jid": chat_jid,
                "expiration": expiration,
                "message": str(to_error(error)),
            },
        )


@dataclass(frozen=True, slots=True)
class WaEphemeralObserverOptions:
    """Inputs for ``create_ephemeral_observer``."""

    logger: Logger
    chat_metadata_store: WaChatMetadataStore


def _spawn(awaitable: Coroutine[Any, Any, None]) -> None:
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        asyncio.run(awaitable)
        return
    task: asyncio.Task[None] = loop.create_task(awaitable)
    task.add_done_callback(lambda done: None if done.cancelled() else done.exception())


def create_ephemeral_observer(
    options: WaEphemeralObserverOptions,
) -> Callable[[WaIncomingMessageEvent], None]:
    """Build the inbound observer refreshing ephemeral state from traffic.

    Never blocks and never rejects: store round-trips are fire-and-forget and
    messages repeating a value share one in-flight round-trip.
    """
    logger = options.logger
    chat_metadata_store = options.chat_metadata_store
    in_flight: dict[str, asyncio.Task[None]] = {}

    def _finish(
        dedupe_key: str,
    ) -> Callable[[asyncio.Task[None]], None]:
        def _remove(task: asyncio.Task[None]) -> None:
            if in_flight.get(dedupe_key) is task:
                del in_flight[dedupe_key]
            if task.cancelled():
                return
            try:
                task.exception()
            except Exception as error:
                logger.debug(
                    "failed to cache observed ephemeral setting",
                    {"message": str(to_error(error))},
                )

        return _remove

    def observe(event: WaIncomingMessageEvent) -> None:
        expiration = event.expiration_seconds
        if expiration is None or expiration <= 0:
            return
        key = event.key
        chat_jid = key.remote_jid if key is not None else ""
        if not chat_jid:
            return
        if (key is not None and (key.is_group or key.is_newsletter)) or is_group_jid(
            chat_jid
        ):
            return
        raw = pick_incoming_ephemeral_setting_timestamp(event.message)
        if raw is None:
            return
        setting_timestamp = normalize_ephemeral_setting_seconds(raw)
        dedupe_key = f"observe:{chat_jid}:{expiration}:{setting_timestamp}"
        existing = in_flight.get(dedupe_key)
        if existing is not None and not existing.done():
            return

        async def _observe() -> None:
            cached = await chat_metadata_store.get_chat_metadata(chat_jid)
            if (
                cached is not None
                and cached.ephemeral_setting_timestamp == setting_timestamp
                and cached.ephemeral_expiration == expiration
            ):
                return
            if (
                cached is not None
                and cached.ephemeral_setting_timestamp is not None
                and cached.ephemeral_setting_timestamp > setting_timestamp
            ):
                return
            await chat_metadata_store.upsert_chat_metadata(
                WaChatMetadataSnapshot(
                    chat_jid=chat_jid,
                    ephemeral_expiration=int(expiration),
                    ephemeral_setting_timestamp=setting_timestamp,
                    updated_at_ms=int(time.time() * 1000),
                )
            )

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        task: asyncio.Task[None] = loop.create_task(_observe())
        in_flight[dedupe_key] = task
        task.add_done_callback(_finish(dedupe_key))

    return observe


__all__: list[str] = [
    "WaEphemeralObserverOptions",
    "WaPersistIncomingEphemeralSettingOptions",
    "create_ephemeral_observer",
    "normalize_ephemeral_setting_seconds",
    "persist_incoming_ephemeral_setting",
]
