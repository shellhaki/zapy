"""Per-domain store locks (mirrors ``src/store/locks/``).

Each class serializes the write paths of one store domain through a per-key
lock chain, while reads run concurrently through a shared/exclusive gate;
``clear`` takes the gate exclusively so no read or write interleaves it.
``destroy`` closes the gate, drains the lock, then destroys the wrapped
store when it supports it. The oracle locks are thin wrappers of exactly
this kind, so one thin class per domain is the whole port.
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Awaitable, Callable, Sequence
from typing import TYPE_CHECKING, Any, TypeVar

if TYPE_CHECKING:
    from zapy._auth.types import WaAuthCredentials
    from zapy._signal.types import (
        PreKeyRecord,
        RegistrationInfo,
        SignedPreKeyRecord,
    )
from zapy._store.contracts.appstate import (
    WaAppStateCollectionStateUpdate,
    WaAppStateCollectionStoreState,
    WaAppStateStore,
)
from zapy._store.contracts.auth import WaAuthStore
from zapy._store.contracts.contact import WaContactStore, WaStoredContactRecord
from zapy._store.contracts.device_list import (
    WaDeviceListSnapshot,
    WaDeviceListStore,
)
from zapy._store.contracts.group_metadata import (
    WaGroupMetadataSnapshot,
    WaGroupMetadataStore,
)
from zapy._store.contracts.identity import WaIdentityStore
from zapy._store.contracts.message import WaMessageStore, WaStoredMessageRecord
from zapy._store.contracts.message_secret import (
    WaMessageSecretEntry,
    WaMessageSecretEntryWithId,
    WaMessageSecretStore,
)
from zapy._store.contracts.pre_key import WaPreKeyStore
from zapy._store.contracts.privacy_token import (
    WaPrivacyTokenStore,
    WaStoredPrivacyTokenRecord,
)
from zapy._store.contracts.retry import WaRetryRequesterStatus, WaRetryStore
from zapy._store.contracts.sender_key import WaGroupSenderKeyList, WaSenderKeyStore
from zapy._store.contracts.session import WaSessionStore
from zapy._store.contracts.signal import WaSignalStore
from zapy._store.contracts.thread import WaThreadStore, WaStoredThreadRecord
from zapy._store.memory.session import signal_address_key

T = TypeVar("T")


async def _fail_with(error: BaseException) -> Any:
    raise error


class _StoreLock:
    """Per-key async mutex chain (mirrors ``StoreLock``).

    Setup runs synchronously at call time: chaining captures the previous
    tracker and installs the new one before returning, so tasks created
    together serialize in creation order even though their bodies run later.
    """

    def __init__(self) -> None:
        self._chains: dict[str, asyncio.Future[None]] = {}
        self._closed = False

    def run(self, key: str, task: Callable[[], Awaitable[T]]) -> Awaitable[T]:
        """Run ``task`` after the previous task queued under ``key``."""
        return self._run_internal(key, task, True)

    def run_many(
        self, keys: Sequence[str], task: Callable[[], Awaitable[T]]
    ) -> Awaitable[T]:
        """Run ``task`` after the chains of every (deduped, sorted) key."""
        if self._closed:
            raise ValueError("store lock is closed")
        key_list = list(keys)
        if not key_list:
            return task()
        if len(key_list) == 1:
            return self._run_internal(key_list[0], task, False)
        ordered = sorted(set(key_list))

        async def _acquire(index: int) -> T:
            if index >= len(ordered):
                return await task()
            return await self._run_internal(
                ordered[index], lambda: _acquire(index + 1), False
            )

        return _acquire(0)

    async def shutdown(self) -> None:
        """Close the lock and wait for every queued task to settle."""
        self._closed = True
        while self._chains:
            pending = list(self._chains.values())
            await asyncio.gather(*pending, return_exceptions=True)

    def _run_internal(
        self, key: str, task: Callable[[], Awaitable[T]], reject_when_closed: bool
    ) -> Awaitable[T]:
        if self._closed and reject_when_closed:
            raise ValueError("store lock is closed")
        loop = asyncio.get_running_loop()
        previous = self._chains.get(key)
        tracker: asyncio.Future[None] = loop.create_future()
        self._chains[key] = tracker

        async def _run() -> T:
            if previous is not None:
                await previous
            try:
                return await task()
            finally:
                if not tracker.done():
                    tracker.set_result(None)
                if self._chains.get(key) is tracker:
                    del self._chains[key]

        return _run()


class _SharedExclusiveGate:
    """Shared/exclusive gate (mirrors ``SharedExclusiveGate``).

    Reads run concurrently; ``run_exclusive`` waits for them to drain and
    blocks new reads until it finishes. ``close`` waits for everything to
    drain; afterwards every operation fails.
    """

    def __init__(self) -> None:
        self._active_shared = 0
        self._pending_exclusive = 0
        self._exclusive_active = False
        self._closed = False
        self._waiters: list[asyncio.Future[None]] = []

    def run_shared(self, task: Callable[[], Awaitable[T]]) -> Awaitable[T]:
        """Run ``task`` alongside other shared tasks."""
        if self._closed:
            return _fail_with(ValueError("shared-exclusive gate is closed"))
        if self._exclusive_active or self._pending_exclusive > 0:
            return self._run_shared_slow(task)
        self._active_shared += 1
        try:
            current: Awaitable[T] = task()
        except Exception as error:
            current = _fail_with(error)
        return self._finish_shared(current)

    async def run_exclusive(self, task: Callable[[], Awaitable[T]]) -> T:
        """Run ``task`` with no other task in flight."""
        await self._acquire_exclusive()
        try:
            return await task()
        finally:
            self._exclusive_active = False
            self._notify_state_change()

    async def close(self) -> None:
        """Close the gate, waiting for every in-flight task to drain."""
        if not self._closed:
            self._closed = True
            self._notify_state_change()
        while (
            self._active_shared > 0
            or self._exclusive_active
            or self._pending_exclusive > 0
        ):
            await self._wait_for_state_change()

    async def _run_shared_slow(self, task: Callable[[], Awaitable[T]]) -> T:
        await self._acquire_shared()
        try:
            return await task()
        finally:
            self._active_shared -= 1
            self._notify_state_change()

    async def _finish_shared(self, current: Awaitable[T]) -> T:
        try:
            return await current
        finally:
            self._active_shared -= 1
            self._notify_state_change()

    async def _acquire_shared(self) -> None:
        if self._closed:
            raise ValueError("shared-exclusive gate is closed")
        while self._exclusive_active or self._pending_exclusive > 0:
            await self._wait_for_state_change()
            if self._closed:
                raise ValueError("shared-exclusive gate is closed")
        self._active_shared += 1

    async def _acquire_exclusive(self) -> None:
        if self._closed:
            raise ValueError("shared-exclusive gate is closed")
        self._pending_exclusive += 1
        self._notify_state_change()
        try:
            while self._exclusive_active or self._active_shared > 0:
                await self._wait_for_state_change()
                if self._closed:
                    raise ValueError("shared-exclusive gate is closed")
            self._exclusive_active = True
        finally:
            self._pending_exclusive -= 1
            self._notify_state_change()

    def _notify_state_change(self) -> None:
        if not self._waiters:
            return
        waiters, self._waiters = self._waiters, []
        for waiter in waiters:
            if not waiter.done():
                waiter.set_result(None)

    async def _wait_for_state_change(self) -> None:
        loop = asyncio.get_running_loop()
        waiter: asyncio.Future[None] = loop.create_future()
        self._waiters.append(waiter)
        await waiter


async def _destroy_wrapped(store: Any) -> None:
    destroy = getattr(store, "destroy", None)
    if not callable(destroy):
        return
    result = destroy()
    if inspect.isawaitable(result):
        await result


class WaAppStateLock(WaAppStateStore):
    """Serialized app-state store (mirrors ``withAppStateLock``)."""

    _CLEAR_KEY = "appstate:clear"

    def __init__(self, store: WaAppStateStore) -> None:
        self._store = store
        self._lock = _StoreLock()
        self._gate = _SharedExclusiveGate()

    async def export_data(self) -> Any:
        return await self._gate.run_shared(self._store.export_data)

    async def upsert_sync_keys(self, keys: Sequence[Any]) -> int:
        return await self._gate.run_shared(
            lambda: self._lock.run_many(
                [f"appstate:syncKey:{key.key_id.hex()}" for key in keys],
                lambda: self._store.upsert_sync_keys(keys),
            )
        )

    async def get_sync_keys_batch(
        self, key_ids: Sequence[bytes]
    ) -> Sequence[Any | None]:
        return await self._gate.run_shared(
            lambda: self._store.get_sync_keys_batch(key_ids)
        )

    async def get_sync_key_data(self, key_id: bytes) -> bytes | None:
        return await self._gate.run_shared(
            lambda: self._store.get_sync_key_data(key_id)
        )

    async def get_sync_key_data_batch(
        self, key_ids: Sequence[bytes]
    ) -> Sequence[bytes | None]:
        return await self._gate.run_shared(
            lambda: self._store.get_sync_key_data_batch(key_ids)
        )

    async def get_active_sync_key(self) -> Any | None:
        return await self._gate.run_shared(self._store.get_active_sync_key)

    async def get_collection_state(
        self, collection: str
    ) -> WaAppStateCollectionStoreState:
        return await self._gate.run_shared(
            lambda: self._store.get_collection_state(collection)
        )

    async def get_collection_states(
        self, collections: Sequence[str]
    ) -> Sequence[WaAppStateCollectionStoreState]:
        return await self._gate.run_shared(
            lambda: self._store.get_collection_states(collections)
        )

    async def set_collection_states(
        self, updates: Sequence[WaAppStateCollectionStateUpdate]
    ) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run_many(
                [f"appstate:collection:{update.collection}" for update in updates],
                lambda: self._store.set_collection_states(updates),
            )
        )

    async def clear(self) -> None:
        await self._gate.run_exclusive(
            lambda: self._lock.run(self._CLEAR_KEY, self._store.clear)
        )

    async def destroy(self) -> None:
        await self._gate.close()
        await self._lock.shutdown()
        await _destroy_wrapped(self._store)


class WaAuthLock(WaAuthStore):
    """Serialized auth store (mirrors ``withAuthLock``)."""

    _KEY = "credentials"

    def __init__(self, store: WaAuthStore) -> None:
        self._store = store
        self._lock = _StoreLock()

    async def load(self) -> WaAuthCredentials | None:
        return await self._lock.run(self._KEY, self._store.load)

    async def save(self, credentials: WaAuthCredentials) -> None:
        return await self._lock.run(self._KEY, lambda: self._store.save(credentials))

    async def clear(self) -> None:
        await self._lock.run(self._KEY, self._store.clear)

    async def destroy(self) -> None:
        await self._lock.shutdown()
        await _destroy_wrapped(self._store)


class WaContactLock(WaContactStore):
    """Serialized contact store (mirrors ``withContactLock``)."""

    _CLEAR_KEY = "contact:clear"

    def __init__(self, store: WaContactStore) -> None:
        self._store = store
        self._lock = _StoreLock()
        self._gate = _SharedExclusiveGate()

    async def upsert(self, record: WaStoredContactRecord) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run(
                f"contact:{record.jid}", lambda: self._store.upsert(record)
            )
        )

    async def upsert_batch(self, records: Sequence[WaStoredContactRecord]) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run_many(
                [f"contact:{record.jid}" for record in records],
                lambda: self._store.upsert_batch(records),
            )
        )

    async def get_by_jid(self, jid: str) -> WaStoredContactRecord | None:
        return await self._gate.run_shared(lambda: self._store.get_by_jid(jid))

    async def get_by_phone_number(self, pn: str) -> WaStoredContactRecord | None:
        return await self._gate.run_shared(lambda: self._store.get_by_phone_number(pn))

    async def delete_by_jid(self, jid: str) -> int:
        return await self._gate.run_shared(
            lambda: self._lock.run(
                f"contact:{jid}", lambda: self._store.delete_by_jid(jid)
            )
        )

    async def clear(self) -> None:
        await self._gate.run_exclusive(
            lambda: self._lock.run(self._CLEAR_KEY, self._store.clear)
        )

    async def destroy(self) -> None:
        await self._gate.close()
        await self._lock.shutdown()
        await _destroy_wrapped(self._store)


class WaDeviceListLock(WaDeviceListStore):
    """Serialized device-list store (mirrors ``withDeviceListLock``)."""

    _CLEAR_KEY = "deviceList:clear"
    _CLEANUP_KEY = "deviceList:cleanup"

    def __init__(self, store: WaDeviceListStore) -> None:
        self._store = store
        self._lock = _StoreLock()
        self._gate = _SharedExclusiveGate()

    async def destroy(self) -> None:
        await self._gate.close()
        await self._lock.shutdown()
        await _destroy_wrapped(self._store)

    async def upsert_user_devices_batch(
        self, snapshots: Sequence[WaDeviceListSnapshot]
    ) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run_many(
                [f"deviceList:user:{snapshot.user_jid}" for snapshot in snapshots],
                lambda: self._store.upsert_user_devices_batch(snapshots),
            )
        )

    async def get_user_devices_batch(
        self, user_jids: Sequence[str], now_ms: int | None = None
    ) -> Sequence[WaDeviceListSnapshot | None]:
        return await self._gate.run_shared(
            lambda: self._store.get_user_devices_batch(user_jids, now_ms)
        )

    async def find_by_any_user_jid(
        self, jid: str, now_ms: int | None = None
    ) -> WaDeviceListSnapshot | None:
        return await self._gate.run_shared(
            lambda: self._store.find_by_any_user_jid(jid, now_ms)
        )

    async def delete_user_devices(self, user_jid: str) -> int:
        return await self._gate.run_shared(
            lambda: self._lock.run(
                f"deviceList:user:{user_jid}",
                lambda: self._store.delete_user_devices(user_jid),
            )
        )

    async def cleanup_expired(self, now_ms: int) -> int:
        return await self._gate.run_exclusive(
            lambda: self._lock.run(
                self._CLEANUP_KEY, lambda: self._store.cleanup_expired(now_ms)
            )
        )

    async def clear(self) -> None:
        await self._gate.run_exclusive(
            lambda: self._lock.run(self._CLEAR_KEY, self._store.clear)
        )


class WaGroupMetadataLock(WaGroupMetadataStore):
    """Serialized group-metadata store (mirrors ``withGroupMetadataLock``)."""

    _CLEAR_KEY = "group-metadata:clear"
    _CLEANUP_KEY = "group-metadata:cleanup"

    def __init__(self, store: WaGroupMetadataStore) -> None:
        self._store = store
        self._lock = _StoreLock()
        self._gate = _SharedExclusiveGate()

    async def destroy(self) -> None:
        await self._gate.close()
        await self._lock.shutdown()
        await _destroy_wrapped(self._store)

    async def upsert_group_metadata(self, snapshot: WaGroupMetadataSnapshot) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run(
                f"group-metadata:group:{snapshot.group_jid}",
                lambda: self._store.upsert_group_metadata(snapshot),
            )
        )

    async def get_group_metadata(
        self, group_jid: str, now_ms: int | None = None
    ) -> WaGroupMetadataSnapshot | None:
        return await self._gate.run_shared(
            lambda: self._store.get_group_metadata(group_jid, now_ms)
        )

    async def delete_group_metadata(self, group_jid: str) -> int:
        return await self._gate.run_shared(
            lambda: self._lock.run(
                f"group-metadata:group:{group_jid}",
                lambda: self._store.delete_group_metadata(group_jid),
            )
        )

    async def cleanup_expired(self, now_ms: int) -> int:
        return await self._gate.run_exclusive(
            lambda: self._lock.run(
                self._CLEANUP_KEY, lambda: self._store.cleanup_expired(now_ms)
            )
        )

    async def clear(self) -> None:
        await self._gate.run_exclusive(
            lambda: self._lock.run(self._CLEAR_KEY, self._store.clear)
        )


class WaIdentityLock(WaIdentityStore):
    """Gated identity store (mirrors ``withIdentityLock``; no key lock)."""

    def __init__(self, store: WaIdentityStore) -> None:
        self._store = store
        self._gate = _SharedExclusiveGate()

    async def get_remote_identity(self, address: Any) -> bytes | None:
        return await self._gate.run_shared(
            lambda: self._store.get_remote_identity(address)
        )

    async def get_remote_identities(
        self, addresses: Sequence[Any]
    ) -> Sequence[bytes | None]:
        return await self._gate.run_shared(
            lambda: self._store.get_remote_identities(addresses)
        )

    async def set_remote_identity(self, address: Any, identity_key: bytes) -> None:
        await self._gate.run_shared(
            lambda: self._store.set_remote_identity(address, identity_key)
        )

    async def set_remote_identities(self, entries: Sequence[Any]) -> None:
        await self._gate.run_shared(lambda: self._store.set_remote_identities(entries))

    async def clear(self) -> None:
        await self._gate.run_exclusive(self._store.clear)

    async def destroy(self) -> None:
        await self._gate.close()
        await _destroy_wrapped(self._store)


class WaMessageSecretLock(WaMessageSecretStore):
    """Gated message-secret store (mirrors ``withMessageSecretLock``)."""

    def __init__(self, store: WaMessageSecretStore) -> None:
        self._store = store
        self._gate = _SharedExclusiveGate()

    async def get(
        self, message_id: str, now_ms: int | None = None
    ) -> WaMessageSecretEntry | None:
        return await self._gate.run_shared(lambda: self._store.get(message_id, now_ms))

    async def get_batch(
        self, message_ids: Sequence[str], now_ms: int | None = None
    ) -> Sequence[WaMessageSecretEntry | None]:
        return await self._gate.run_shared(
            lambda: self._store.get_batch(message_ids, now_ms)
        )

    async def set(self, message_id: str, entry: WaMessageSecretEntry) -> None:
        await self._gate.run_shared(lambda: self._store.set(message_id, entry))

    async def set_batch(self, entries: Sequence[WaMessageSecretEntryWithId]) -> None:
        await self._gate.run_shared(lambda: self._store.set_batch(entries))

    async def cleanup_expired(self, now_ms: int) -> int:
        return await self._gate.run_exclusive(
            lambda: self._store.cleanup_expired(now_ms)
        )

    async def clear(self) -> None:
        await self._gate.run_exclusive(self._store.clear)

    async def destroy(self) -> None:
        await self._gate.close()
        await _destroy_wrapped(self._store)


class WaMessageLock(WaMessageStore):
    """Serialized message store (mirrors ``withMessageLock``)."""

    _CLEAR_KEY = "message:clear"

    def __init__(self, store: WaMessageStore) -> None:
        self._store = store
        self._lock = _StoreLock()
        self._gate = _SharedExclusiveGate()

    async def upsert(self, record: WaStoredMessageRecord) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run(
                f"message:{record.id}", lambda: self._store.upsert(record)
            )
        )

    async def upsert_batch(self, records: Sequence[WaStoredMessageRecord]) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run_many(
                [f"message:{record.id}" for record in records],
                lambda: self._store.upsert_batch(records),
            )
        )

    async def get_by_id(self, id: str) -> WaStoredMessageRecord | None:
        return await self._gate.run_shared(lambda: self._store.get_by_id(id))

    async def list_by_thread(
        self,
        thread_jid: str,
        limit: int | None = None,
        before_timestamp_ms: int | None = None,
    ) -> Sequence[WaStoredMessageRecord]:
        return await self._gate.run_shared(
            lambda: self._store.list_by_thread(thread_jid, limit, before_timestamp_ms)
        )

    async def delete_by_id(self, id: str) -> int:
        return await self._gate.run_shared(
            lambda: self._lock.run(
                f"message:{id}", lambda: self._store.delete_by_id(id)
            )
        )

    async def clear(self) -> None:
        await self._gate.run_exclusive(
            lambda: self._lock.run(self._CLEAR_KEY, self._store.clear)
        )

    async def destroy(self) -> None:
        await self._gate.close()
        await self._lock.shutdown()
        await _destroy_wrapped(self._store)


class WaPreKeyLock(WaPreKeyStore):
    """Serialized pre-key store (mirrors ``withPreKeyLock``).

    Consuming is independent of generation, so it uses a per-id key instead
    of the shared generation key: no queueing behind generation/upload.
    """

    _KEY = "prekey:prekeys"
    _SERVER_KEY = "prekey:serverHasPreKeys"
    _CLEAR_KEY = "prekey:clear"
    _CONSUME_PREFIX = "prekey:consume:"

    def __init__(self, store: WaPreKeyStore) -> None:
        self._store = store
        self._lock = _StoreLock()
        self._gate = _SharedExclusiveGate()

    async def put_pre_key(self, record: PreKeyRecord) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run(self._KEY, lambda: self._store.put_pre_key(record))
        )

    async def get_or_gen_pre_keys(
        self,
        count: int | float,
        generator: Callable[[int], PreKeyRecord | Awaitable[PreKeyRecord]],
    ) -> list[PreKeyRecord]:
        return await self._gate.run_shared(
            lambda: self._lock.run(
                self._KEY, lambda: self._store.get_or_gen_pre_keys(count, generator)
            )
        )

    async def get_pre_key_by_id(self, key_id: int) -> PreKeyRecord | None:
        return await self._gate.run_shared(
            lambda: self._store.get_pre_key_by_id(key_id)
        )

    async def get_pre_keys_by_id(self, key_ids: list[int]) -> list[PreKeyRecord | None]:
        return await self._gate.run_shared(
            lambda: self._store.get_pre_keys_by_id(key_ids)
        )

    async def consume_pre_key_by_id(self, key_id: int) -> PreKeyRecord | None:
        return await self._gate.run_shared(
            lambda: self._lock.run(
                f"{self._CONSUME_PREFIX}{key_id}",
                lambda: self._store.consume_pre_key_by_id(key_id),
            )
        )

    async def get_or_gen_single_pre_key(
        self, generator: Callable[[int], PreKeyRecord | Awaitable[PreKeyRecord]]
    ) -> PreKeyRecord:
        return await self._gate.run_shared(
            lambda: self._lock.run(
                self._KEY, lambda: self._store.get_or_gen_single_pre_key(generator)
            )
        )

    async def mark_key_as_uploaded(self, key_id: int) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run(
                self._KEY, lambda: self._store.mark_key_as_uploaded(key_id)
            )
        )

    async def set_server_has_pre_keys(self, value: bool) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run(
                self._SERVER_KEY, lambda: self._store.set_server_has_pre_keys(value)
            )
        )

    async def get_server_has_pre_keys(self) -> bool:
        return await self._gate.run_shared(self._store.get_server_has_pre_keys)

    async def clear(self) -> None:
        await self._gate.run_exclusive(
            lambda: self._lock.run(self._CLEAR_KEY, self._store.clear)
        )

    async def destroy(self) -> None:
        await self._gate.close()
        await self._lock.shutdown()
        await _destroy_wrapped(self._store)


class WaPrivacyTokenLock(WaPrivacyTokenStore):
    """Serialized privacy-token store (mirrors ``withPrivacyTokenLock``)."""

    def __init__(self, store: WaPrivacyTokenStore) -> None:
        self._store = store
        self._lock = _StoreLock()
        self._gate = _SharedExclusiveGate()

    async def destroy(self) -> None:
        await self._gate.close()
        await self._lock.shutdown()
        await _destroy_wrapped(self._store)

    async def upsert(self, record: WaStoredPrivacyTokenRecord) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run(
                f"pt:{record.jid}", lambda: self._store.upsert(record)
            )
        )

    async def upsert_batch(self, records: Sequence[WaStoredPrivacyTokenRecord]) -> None:
        await self._gate.run_exclusive(lambda: self._store.upsert_batch(records))

    async def get_by_jid(self, jid: str) -> WaStoredPrivacyTokenRecord | None:
        return await self._gate.run_shared(lambda: self._store.get_by_jid(jid))

    async def delete_by_jid(self, jid: str) -> int:
        return await self._gate.run_shared(
            lambda: self._lock.run(f"pt:{jid}", lambda: self._store.delete_by_jid(jid))
        )

    async def clear(self) -> None:
        await self._gate.run_exclusive(self._store.clear)


class WaRetryLock(WaRetryStore):
    """Serialized retry store (mirrors ``withRetryLock``)."""

    _CLEANUP_KEY = "retry:cleanup"
    _CLEAR_KEY = "retry:clear"

    def __init__(self, store: WaRetryStore) -> None:
        self._store = store
        self._lock = _StoreLock()
        self._gate = _SharedExclusiveGate()

    async def get_outbound_requester_status(
        self, message_id: str, requester_device_jid: str
    ) -> WaRetryRequesterStatus | None:
        return await self._gate.run_shared(
            lambda: self._store.get_outbound_requester_status(
                message_id, requester_device_jid
            )
        )

    async def get_ttl_ms(self) -> int | None:
        return await self._store.get_ttl_ms()

    async def supports_raw_replay_payload(self) -> bool:
        return await self._store.supports_raw_replay_payload()

    async def destroy(self) -> None:
        await self._gate.close()
        await self._lock.shutdown()
        await _destroy_wrapped(self._store)

    async def upsert_outbound_message(self, record: Any) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run(
                f"retry:outbound:{record.message_id}",
                lambda: self._store.upsert_outbound_message(record),
            )
        )

    async def delete_outbound_message(self, message_id: str) -> int:
        return await self._gate.run_shared(
            lambda: self._lock.run(
                f"retry:outbound:{message_id}",
                lambda: self._store.delete_outbound_message(message_id),
            )
        )

    async def get_outbound_message(self, message_id: str) -> Any | None:
        return await self._gate.run_shared(
            lambda: self._store.get_outbound_message(message_id)
        )

    async def update_outbound_message_state(
        self, message_id: str, state: Any, updated_at_ms: int, expires_at_ms: int
    ) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run(
                f"retry:outbound:{message_id}",
                lambda: self._store.update_outbound_message_state(
                    message_id, state, updated_at_ms, expires_at_ms
                ),
            )
        )

    async def mark_outbound_requester_delivered(
        self,
        message_id: str,
        requester_device_jid: str,
        updated_at_ms: int,
        expires_at_ms: int,
    ) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run_many(
                [
                    f"retry:outbound:{message_id}",
                    f"retry:outbound:{message_id}:{requester_device_jid}",
                ],
                lambda: self._store.mark_outbound_requester_delivered(
                    message_id, requester_device_jid, updated_at_ms, expires_at_ms
                ),
            )
        )

    async def increment_inbound_counter(
        self,
        message_id: str,
        requester_jid: str,
        updated_at_ms: int,
        expires_at_ms: int,
    ) -> int:
        return await self._gate.run_shared(
            lambda: self._lock.run(
                f"retry:inbound:{message_id}:{requester_jid}",
                lambda: self._store.increment_inbound_counter(
                    message_id, requester_jid, updated_at_ms, expires_at_ms
                ),
            )
        )

    async def cleanup_expired(self, now_ms: int) -> int:
        return await self._gate.run_exclusive(
            lambda: self._lock.run(
                self._CLEANUP_KEY, lambda: self._store.cleanup_expired(now_ms)
            )
        )

    async def clear(self) -> None:
        await self._gate.run_exclusive(
            lambda: self._lock.run(self._CLEAR_KEY, self._store.clear)
        )


def _sender_key_lock_key(group_id: str, sender: Any) -> str:
    return f"senderKey:{group_id}:{signal_address_key(sender)}"


def _sender_distribution_lock_key(group_id: str, sender: Any) -> str:
    return f"senderKeyDistribution:{group_id}:{signal_address_key(sender)}"


def _sender_any_lock_key(sender: Any) -> str:
    return f"senderKey:any:{signal_address_key(sender)}"


class WaSenderKeyLock(WaSenderKeyStore):
    """Serialized sender-key store (mirrors ``withSenderKeyLock``)."""

    _CLEAR_KEY = "senderKey:clear"

    def __init__(self, store: WaSenderKeyStore) -> None:
        self._store = store
        self._lock = _StoreLock()
        self._gate = _SharedExclusiveGate()

    async def upsert_sender_key(self, record: Any) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run_many(
                [
                    _sender_any_lock_key(record.sender),
                    _sender_key_lock_key(record.group_id, record.sender),
                ],
                lambda: self._store.upsert_sender_key(record),
            )
        )

    async def upsert_sender_key_distribution(self, record: Any) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run_many(
                [
                    _sender_any_lock_key(record.sender),
                    _sender_distribution_lock_key(record.group_id, record.sender),
                ],
                lambda: self._store.upsert_sender_key_distribution(record),
            )
        )

    async def upsert_sender_key_distributions(self, records: Sequence[Any]) -> None:
        keys: list[str] = []
        for record in records:
            keys.append(_sender_any_lock_key(record.sender))
            keys.append(_sender_distribution_lock_key(record.group_id, record.sender))
        await self._gate.run_shared(
            lambda: self._lock.run_many(
                keys, lambda: self._store.upsert_sender_key_distributions(records)
            )
        )

    async def get_group_sender_key_list(self, group_id: str) -> WaGroupSenderKeyList:
        return await self._gate.run_shared(
            lambda: self._store.get_group_sender_key_list(group_id)
        )

    async def get_device_sender_key(self, group_id: str, sender: Any) -> Any | None:
        return await self._gate.run_shared(
            lambda: self._store.get_device_sender_key(group_id, sender)
        )

    async def get_device_sender_key_distributions(
        self, group_id: str, senders: Sequence[Any]
    ) -> Sequence[Any | None]:
        return await self._gate.run_shared(
            lambda: self._store.get_device_sender_key_distributions(group_id, senders)
        )

    async def delete_device_sender_key(
        self, target: Any, group_id: str | None = None
    ) -> int:
        if group_id is not None:
            keys = [
                _sender_any_lock_key(target),
                _sender_key_lock_key(group_id, target),
                _sender_distribution_lock_key(group_id, target),
            ]
        else:
            keys = [_sender_any_lock_key(target)]
        return await self._gate.run_shared(
            lambda: self._lock.run_many(
                keys, lambda: self._store.delete_device_sender_key(target, group_id)
            )
        )

    async def mark_forget_sender_key(
        self, group_id: str, participants: Sequence[Any]
    ) -> int:
        keys = []
        for participant in participants:
            keys.append(_sender_any_lock_key(participant))
            keys.append(_sender_key_lock_key(group_id, participant))
        return await self._gate.run_shared(
            lambda: self._lock.run_many(
                keys,
                lambda: self._store.mark_forget_sender_key(group_id, participants),
            )
        )

    async def clear(self) -> None:
        await self._gate.run_exclusive(
            lambda: self._lock.run(self._CLEAR_KEY, self._store.clear)
        )

    async def destroy(self) -> None:
        await self._gate.close()
        await self._lock.shutdown()
        await _destroy_wrapped(self._store)


class WaSessionLock(WaSessionStore):
    """Gated session store (mirrors ``withSessionLock``; no key lock)."""

    def __init__(self, store: WaSessionStore) -> None:
        self._store = store
        self._gate = _SharedExclusiveGate()

    async def has_session(self, address: Any) -> bool:
        return await self._gate.run_shared(lambda: self._store.has_session(address))

    async def has_sessions(self, addresses: Sequence[Any]) -> Sequence[bool]:
        return await self._gate.run_shared(lambda: self._store.has_sessions(addresses))

    async def get_session(self, address: Any) -> Any | None:
        return await self._gate.run_shared(lambda: self._store.get_session(address))

    async def get_sessions_batch(
        self, addresses: Sequence[Any]
    ) -> Sequence[Any | None]:
        return await self._gate.run_shared(
            lambda: self._store.get_sessions_batch(addresses)
        )

    async def set_session(self, address: Any, session: Any) -> None:
        await self._gate.run_shared(lambda: self._store.set_session(address, session))

    async def set_sessions_batch(self, entries: Sequence[Any]) -> None:
        await self._gate.run_shared(lambda: self._store.set_sessions_batch(entries))

    async def delete_session(self, address: Any) -> None:
        await self._gate.run_shared(lambda: self._store.delete_session(address))

    async def clear(self) -> None:
        await self._gate.run_exclusive(self._store.clear)

    async def destroy(self) -> None:
        await self._gate.close()
        await _destroy_wrapped(self._store)


class WaSignalLock(WaSignalStore):
    """Serialized signal store (mirrors ``withSignalLock``).

    The per-send ``get_registration_info`` read is memoized write-through:
    the remaining reads change only on rare signed-prekey rotation.
    """

    _REGISTRATION_KEY = "signal:registration"
    _SIGNED_PREKEY_KEY = "signal:signedPreKey"
    _CLEAR_KEY = "signal:clear"

    def __init__(self, store: WaSignalStore) -> None:
        self._store = store
        self._lock = _StoreLock()
        self._gate = _SharedExclusiveGate()
        self._has_cached_reg_info = False
        self._cached_reg_info: RegistrationInfo | None = None

    async def _read_registration_info(self) -> RegistrationInfo | None:
        if self._has_cached_reg_info:
            return self._cached_reg_info
        info = await self._store.get_registration_info()
        self._cached_reg_info = info
        self._has_cached_reg_info = True
        return info

    async def get_registration_info(self) -> RegistrationInfo | None:
        return await self._gate.run_shared(self._read_registration_info)

    async def set_registration_info(self, info: RegistrationInfo) -> None:
        async def _write() -> None:
            await self._store.set_registration_info(info)
            self._cached_reg_info = info
            self._has_cached_reg_info = True

        await self._gate.run_shared(
            lambda: self._lock.run(self._REGISTRATION_KEY, _write)
        )

    async def get_signed_pre_key(self) -> SignedPreKeyRecord | None:
        return await self._gate.run_shared(self._store.get_signed_pre_key)

    async def set_signed_pre_key(self, record: SignedPreKeyRecord) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run(
                self._SIGNED_PREKEY_KEY,
                lambda: self._store.set_signed_pre_key(record),
            )
        )

    async def get_signed_pre_key_by_id(self, key_id: int) -> SignedPreKeyRecord | None:
        return await self._gate.run_shared(
            lambda: self._store.get_signed_pre_key_by_id(key_id)
        )

    async def set_signed_pre_key_rotation_ts(self, value: int | None) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run(
                self._SIGNED_PREKEY_KEY,
                lambda: self._store.set_signed_pre_key_rotation_ts(value),
            )
        )

    async def get_signed_pre_key_rotation_ts(self) -> int | None:
        return await self._gate.run_shared(self._store.get_signed_pre_key_rotation_ts)

    async def clear(self) -> None:
        async def _clear() -> None:
            await self._store.clear()
            self._cached_reg_info = None
            self._has_cached_reg_info = False

        await self._gate.run_exclusive(lambda: self._lock.run(self._CLEAR_KEY, _clear))

    async def destroy(self) -> None:
        await self._gate.close()
        await self._lock.shutdown()
        await _destroy_wrapped(self._store)


class WaThreadLock(WaThreadStore):
    """Serialized thread store (mirrors ``withThreadLock``)."""

    _CLEAR_KEY = "thread:clear"

    def __init__(self, store: WaThreadStore) -> None:
        self._store = store
        self._lock = _StoreLock()
        self._gate = _SharedExclusiveGate()

    async def upsert(self, record: WaStoredThreadRecord) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run(
                f"thread:{record.jid}", lambda: self._store.upsert(record)
            )
        )

    async def upsert_batch(self, records: Sequence[WaStoredThreadRecord]) -> None:
        await self._gate.run_shared(
            lambda: self._lock.run_many(
                [f"thread:{record.jid}" for record in records],
                lambda: self._store.upsert_batch(records),
            )
        )

    async def get_by_jid(self, jid: str) -> WaStoredThreadRecord | None:
        return await self._gate.run_shared(lambda: self._store.get_by_jid(jid))

    async def list(self, limit: int | None = None) -> Sequence[WaStoredThreadRecord]:
        return await self._gate.run_shared(lambda: self._store.list(limit))

    async def delete_by_jid(self, jid: str) -> int:
        return await self._gate.run_shared(
            lambda: self._lock.run(
                f"thread:{jid}", lambda: self._store.delete_by_jid(jid)
            )
        )

    async def clear(self) -> None:
        await self._gate.run_exclusive(
            lambda: self._lock.run(self._CLEAR_KEY, self._store.clear)
        )

    async def destroy(self) -> None:
        await self._gate.close()
        await self._lock.shutdown()
        await _destroy_wrapped(self._store)
