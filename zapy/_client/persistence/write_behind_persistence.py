"""Write-behind persistence queues (mirrors ``persistence/WriteBehindPersistence.ts``).

# DEVIATION: the TS ``BackgroundQueue`` pumps writes in the background while
this port coalesces pending writes and drains them on ``flush``/``destroy``.
The merge behavior, batching, timeout accounting and destroy/restart semantics
are identical; only the pump timing differs (no background task is spawned
from the synchronous ``persist_*`` entry points).
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Generic, TypeVar

from zapy._infra.log import Logger
from zapy._store.contracts.contact import WaContactStore, WaStoredContactRecord
from zapy._store.contracts.message import WaMessageStore, WaStoredMessageRecord
from zapy._store.contracts.thread import WaThreadStore, WaStoredThreadRecord
from zapy._util.primitives import to_error

T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class WaWriteBehindOptions:
    """Queue tuning (mirrors ``WaWriteBehindOptions``)."""

    max_pending_keys: int = 4096
    max_write_concurrency: int = 4
    flush_timeout_ms: int = 5000


@dataclass(frozen=True, slots=True)
class BackgroundQueueFlushResult:
    """Per-domain drain outcome."""

    flushed: int = 0
    remaining: int = 0


@dataclass(frozen=True, slots=True)
class WriteBehindDrainResult:
    """Combined drain outcome across messages/threads/contacts."""

    messages: BackgroundQueueFlushResult = BackgroundQueueFlushResult()
    threads: BackgroundQueueFlushResult = BackgroundQueueFlushResult()
    contacts: BackgroundQueueFlushResult = BackgroundQueueFlushResult()
    flushed: int = 0
    remaining: int = 0


def _merge_thread(
    previous: WaStoredThreadRecord, incoming: WaStoredThreadRecord
) -> WaStoredThreadRecord:
    def _pick(old: Any | None, new: Any | None) -> Any | None:
        return new if new is not None else old

    return WaStoredThreadRecord(
        jid=incoming.jid,
        name=_pick(previous.name, incoming.name),
        unread_count=_pick(previous.unread_count, incoming.unread_count),
        archived=_pick(previous.archived, incoming.archived),
        pinned=_pick(previous.pinned, incoming.pinned),
        mute_end_ms=_pick(previous.mute_end_ms, incoming.mute_end_ms),
        marked_as_unread=_pick(previous.marked_as_unread, incoming.marked_as_unread),
        ephemeral_expiration=_pick(
            previous.ephemeral_expiration, incoming.ephemeral_expiration
        ),
        ephemeral_setting_timestamp=_pick(
            previous.ephemeral_setting_timestamp,
            incoming.ephemeral_setting_timestamp,
        ),
    )


def _merge_contact(
    previous: WaStoredContactRecord, incoming: WaStoredContactRecord
) -> WaStoredContactRecord:
    return WaStoredContactRecord(
        jid=incoming.jid,
        last_updated_ms=max(previous.last_updated_ms, incoming.last_updated_ms),
        display_name=incoming.display_name
        if incoming.display_name is not None
        else previous.display_name,
        push_name=incoming.push_name
        if incoming.push_name is not None
        else previous.push_name,
        lid=incoming.lid if incoming.lid is not None else previous.lid,
        phone_number=incoming.phone_number
        if incoming.phone_number is not None
        else previous.phone_number,
        username=incoming.username
        if incoming.username is not None
        else previous.username,
    )


class _PendingQueue(Generic[T]):
    """Coalescing pending-write map drained by ``flush``/``destroy``."""

    def __init__(
        self,
        domain: str,
        logger: Logger,
        writer: Callable[[T], Awaitable[None]],
        batch_writer: Callable[[list[T]], Awaitable[None]] | None,
        coalesce: Callable[[T, T], T] | None,
        options: WaWriteBehindOptions,
    ) -> None:
        self._domain = domain
        self._logger = logger
        self._writer = writer
        self._batch_writer = batch_writer
        self._coalesce = coalesce
        self._options = options
        self._pending: dict[str, T] = {}
        self._destroyed = False
        self._discarded = 0

    def _check_live(self) -> None:
        if self._destroyed:
            raise RuntimeError("background queue is destroyed")

    def enqueue(self, key: str, value: T) -> None:
        """Stage ``value`` under ``key``, coalescing with a pending entry."""
        self._check_live()
        existing = self._pending.get(key)
        if existing is not None and self._coalesce is not None:
            self._pending[key] = self._coalesce(existing, value)
        elif existing is not None:
            self._pending[key] = value
        else:
            if len(self._pending) >= self._options.max_pending_keys:
                self._logger.warn(
                    "write-behind discarded pending write",
                    {"domain": self._domain, "key": key},
                )
                self._discarded += 1
                return
            self._pending[key] = value

    async def enqueue_async(self, key: str, value: T) -> None:
        """Async ``enqueue`` (mirrors ``enqueueAsync``; still drains on flush)."""
        self.enqueue(key, value)

    async def flush(self, timeout_ms: int) -> BackgroundQueueFlushResult:
        """Write every pending entry, honouring ``timeout_ms``."""
        flushed = 0
        deadline = time.monotonic() + timeout_ms / 1000.0
        entries = list(self._pending.items())
        self._pending.clear()
        batch_writer = self._batch_writer
        if len(entries) > 1 and batch_writer is not None:
            try:
                remaining_s = max(0.0, deadline - time.monotonic())
                # Shielded: a flush timeout reports the entries as remaining
                # without cancelling the in-flight store write.
                await asyncio.wait_for(
                    asyncio.shield(batch_writer([value for _, value in entries])),
                    timeout=remaining_s,
                )
                return BackgroundQueueFlushResult(flushed=len(entries), remaining=0)
            except (asyncio.TimeoutError, TimeoutError):
                for key, value in entries:
                    self._pending.setdefault(key, value)
                return BackgroundQueueFlushResult(
                    flushed=0, remaining=len(self._pending)
                )
            except Exception as error:  # noqa: BLE001 - logged, like the TS onError
                for key, value in entries:
                    self._on_error(key, value, error)
                return BackgroundQueueFlushResult(flushed=0, remaining=0)
        for index, (key, value) in enumerate(entries):
            remaining_s = deadline - time.monotonic()
            if remaining_s <= 0:
                for rest_key, rest_value in entries[index:]:
                    self._pending.setdefault(rest_key, rest_value)
                break
            try:
                await asyncio.wait_for(
                    asyncio.shield(self._writer(value)), timeout=remaining_s
                )
                flushed += 1
            except (asyncio.TimeoutError, TimeoutError):
                self._pending[key] = value
                for rest_key, rest_value in entries[index + 1 :]:
                    self._pending.setdefault(rest_key, rest_value)
                break
            except Exception as error:  # noqa: BLE001 - logged, like the TS onError
                self._on_error(key, value, error)
        return BackgroundQueueFlushResult(flushed=flushed, remaining=len(self._pending))

    def _on_error(self, key: str, value: T, error: Exception) -> None:
        self._logger.warn(
            "write-behind error",
            {"domain": self._domain, "key": key, "message": str(to_error(error))},
        )

    def mark_destroyed(self) -> None:
        """Refuse new enqueues while keeping pending entries for a later flush."""
        self._destroyed = True

    def destroy(self) -> dict[str, T]:
        """Mark destroyed; returns entries still pending."""
        self._destroyed = True
        pending = dict(self._pending)
        self._pending.clear()
        return pending

    def restore(self, entries: dict[str, T]) -> None:
        """Re-arm after ``destroy``; used by ``restart``."""
        self._destroyed = False
        self._pending.update(entries)


@dataclass(frozen=True, slots=True)
class WriteBehindStores:
    """Backing stores drained by the write-behind queues."""

    message_store: WaMessageStore
    thread_store: WaThreadStore
    contact_store: WaContactStore


class WriteBehindPersistence:
    """Coalescing write-behind cache over the message/thread/contact stores."""

    def __init__(
        self,
        stores: WriteBehindStores,
        logger: Logger,
        options: WaWriteBehindOptions | None = None,
    ) -> None:
        self._logger = logger
        self._stores = stores
        self._options = options or WaWriteBehindOptions()
        self._flush_timeout_ms = self._options.flush_timeout_ms
        self._destroyed = False
        self._queues = self._build_queues()

    def _build_queues(
        self,
    ) -> dict[str, _PendingQueue[Any]]:
        options = self._options
        return {
            "messages": _PendingQueue[WaStoredMessageRecord](
                "messages",
                self._logger,
                self._stores.message_store.upsert,
                self._stores.message_store.upsert_batch,
                None,
                options,
            ),
            "threads": _PendingQueue[WaStoredThreadRecord](
                "threads",
                self._logger,
                self._stores.thread_store.upsert,
                self._stores.thread_store.upsert_batch,
                _merge_thread,
                options,
            ),
            "contacts": _PendingQueue[WaStoredContactRecord](
                "contacts",
                self._logger,
                self._stores.contact_store.upsert,
                self._stores.contact_store.upsert_batch,
                _merge_contact,
                options,
            ),
        }

    def restart(self) -> None:
        """Re-arm the queues after ``destroy``; no-op when already live."""
        if not self._destroyed:
            return
        self._queues = self._build_queues()
        self._destroyed = False

    def persist_message(self, record: WaStoredMessageRecord) -> None:
        """Stage a message write."""
        self._queues["messages"].enqueue(f"msg:{record.id}", record)

    async def persist_message_async(self, record: WaStoredMessageRecord) -> None:
        """Stage a message write (async entry point)."""
        await self._queues["messages"].enqueue_async(f"msg:{record.id}", record)

    def persist_thread(self, record: WaStoredThreadRecord) -> None:
        """Stage a thread write."""
        self._queues["threads"].enqueue(f"thread:{record.jid}", record)

    async def persist_thread_async(self, record: WaStoredThreadRecord) -> None:
        """Stage a thread write (async entry point)."""
        await self._queues["threads"].enqueue_async(f"thread:{record.jid}", record)

    def persist_contact(self, record: WaStoredContactRecord) -> None:
        """Stage a contact write."""
        self._queues["contacts"].enqueue(f"contact:{record.jid}", record)

    async def persist_contact_async(self, record: WaStoredContactRecord) -> None:
        """Stage a contact write (async entry point)."""
        await self._queues["contacts"].enqueue_async(f"contact:{record.jid}", record)

    async def flush(self, timeout_ms: int | None = None) -> WriteBehindDrainResult:
        """Drain every domain; reports entries still pending on timeout."""
        timeout = self._flush_timeout_ms if timeout_ms is None else timeout_ms
        messages = await self._queues["messages"].flush(timeout)
        threads = await self._queues["threads"].flush(timeout)
        contacts = await self._queues["contacts"].flush(timeout)
        result = self._to_drain_result(messages, threads, contacts)
        if result.remaining > 0:
            self._logger.warn(
                "write-behind flush finished with pending writes",
                {
                    "messagesRemaining": messages.remaining,
                    "threadsRemaining": threads.remaining,
                    "contactsRemaining": contacts.remaining,
                },
            )
        return result

    async def destroy(self, timeout_ms: int | None = None) -> WriteBehindDrainResult:
        """Drain then destroy the queues; ``restart`` re-arms them.

        Entries still pending after the timeout are kept (not dropped) so a
        later ``flush`` can complete them; only new enqueues are refused.
        """
        result = await self.flush(
            self._flush_timeout_ms if timeout_ms is None else timeout_ms
        )
        for queue in self._queues.values():
            queue.mark_destroyed()
        self._destroyed = True
        if result.remaining > 0:
            self._logger.warn(
                "write-behind destroy finished with pending writes",
                {
                    "messagesRemaining": result.messages.remaining,
                    "threadsRemaining": result.threads.remaining,
                    "contactsRemaining": result.contacts.remaining,
                },
            )
        return result

    def _to_drain_result(
        self,
        messages: BackgroundQueueFlushResult,
        threads: BackgroundQueueFlushResult,
        contacts: BackgroundQueueFlushResult,
    ) -> WriteBehindDrainResult:
        return WriteBehindDrainResult(
            messages=messages,
            threads=threads,
            contacts=contacts,
            flushed=messages.flushed + threads.flushed + contacts.flushed,
            remaining=messages.remaining + threads.remaining + contacts.remaining,
        )


__all__: list[str] = [
    "BackgroundQueueFlushResult",
    "WaWriteBehindOptions",
    "WriteBehindDrainResult",
    "WriteBehindPersistence",
    "WriteBehindStores",
]
