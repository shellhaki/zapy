"""Port of the store-infra TS tests.

Covers ``src/store/locks/__tests__/locks.test.ts``,
``src/store/cache/__tests__/cache.test.ts``,
``src/store/cache/__tests__/idle-ttl.test.ts`` and the runtime assertions of
``src/store/__tests__/create-store.test.ts`` (plus the runtime essence of
``create-store-typing.test.ts``: full and partial backends).
"""

from __future__ import annotations

import asyncio
import math
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any

import pytest

from zapy._auth.types import WaAuthCredentials
from zapy._crypto.curves.types import SignalKeyPair
from zapy._infra.log import Logger
from zapy._signal.types import PreKeyRecord, RegistrationInfo, SignedPreKeyRecord
from zapy._store.cache import IdleExpiry, IdleSweepClock
from zapy._store.cache.identity import with_identity_cache
from zapy._store.cache.privacy_token import with_privacy_token_cache
from zapy._store.cache.sender_key import with_sender_key_cache
from zapy._store.cache.session import with_session_cache
from zapy._store.contracts.message import WaMessageStore, WaStoredMessageRecord
from zapy._store.contracts.pre_key import WaPreKeyStore
from zapy._store.contracts.privacy_token import (
    WaPrivacyTokenStore,
    WaStoredPrivacyTokenRecord,
)
from zapy._store.create_store import (
    WaCacheLayerOptions,
    WaCreateStoreOptions,
    WaStoreBackend,
    create_store,
)
from zapy._store.locks import WaMessageLock, WaPreKeyLock, WaPrivacyTokenLock
from zapy._store.memory.device_list import WaDeviceListMemoryStoreRecord
from zapy._store.memory.group_metadata import WaGroupMetadataMemoryStoreRecord
from zapy._store.memory.identity import WaIdentityMemoryStore
from zapy._store.memory.privacy_token import WaPrivacyTokenMemoryStore
from zapy._store.memory.sender_key import SenderKeyMemoryStore
from zapy._store.memory.session import WaSessionMemoryStore


@dataclass(frozen=True, slots=True)
class _Addr:
    user: str
    device: int = 0
    server: str | None = None


@dataclass(frozen=True, slots=True)
class _SenderKey:
    group_id: str
    sender: _Addr
    key_id: int = 1
    iteration: int = 0
    chain_key: bytes = b"\x01"
    signing_public_key: bytes = b"\x02"


@dataclass(frozen=True, slots=True)
class _SenderKeyDistribution:
    group_id: str
    sender: _Addr
    key_id: int = 1
    timestamp_ms: int = 1


@dataclass(frozen=True, slots=True)
class _SessionEntry:
    address: _Addr
    session: Any


@dataclass(frozen=True, slots=True)
class _IdentityEntry:
    address: _Addr
    identity_key: bytes


def _addr(user: str, device: int = 0) -> _Addr:
    return _Addr(user=user, device=device)


def _sess(marker: int) -> dict[str, int]:
    return {"marker": marker}


def _key_pair() -> SignalKeyPair:
    return SignalKeyPair(pub_key=bytes(32), priv_key=bytes(32))


def _pre_key_record(key_id: int) -> PreKeyRecord:
    return PreKeyRecord(key_id=key_id, key_pair=_key_pair())


def _token(jid: str, **fields: Any) -> WaStoredPrivacyTokenRecord:
    return WaStoredPrivacyTokenRecord(jid=jid, updated_at_ms=1, **fields)


class _MessageFake(WaMessageStore):
    def __init__(
        self, on_upsert: Callable[[WaStoredMessageRecord], Awaitable[None]]
    ) -> None:
        self._records: dict[str, WaStoredMessageRecord] = {}
        self._on_upsert = on_upsert

    async def upsert(self, record: WaStoredMessageRecord) -> None:
        await self._on_upsert(record)
        self._records[record.id] = record

    async def upsert_batch(self, records: Sequence[WaStoredMessageRecord]) -> None:
        for record in records:
            await self._on_upsert(record)
            self._records[record.id] = record

    async def get_by_id(self, id: str) -> WaStoredMessageRecord | None:
        return self._records.get(id)

    async def list_by_thread(
        self,
        thread_jid: str,
        limit: int | None = None,
        before_timestamp_ms: int | None = None,
    ) -> Sequence[WaStoredMessageRecord]:
        return [
            record
            for record in self._records.values()
            if record.thread_jid == thread_jid
        ]

    async def delete_by_id(self, id: str) -> int:
        return 1 if self._records.pop(id, None) is not None else 0

    async def clear(self) -> None:
        self._records.clear()


class _PrivacyTokenFake(WaPrivacyTokenStore):
    def __init__(
        self, on_upsert: Callable[[WaStoredPrivacyTokenRecord], Awaitable[None]]
    ) -> None:
        self._records: dict[str, WaStoredPrivacyTokenRecord] = {}
        self._on_upsert = on_upsert

    async def upsert(self, record: WaStoredPrivacyTokenRecord) -> None:
        await self._on_upsert(record)
        self._records[record.jid] = record

    async def upsert_batch(self, records: Sequence[WaStoredPrivacyTokenRecord]) -> None:
        for record in records:
            await self._on_upsert(record)
            self._records[record.jid] = record

    async def get_by_jid(self, jid: str) -> WaStoredPrivacyTokenRecord | None:
        return self._records.get(jid)

    async def delete_by_jid(self, jid: str) -> int:
        return 1 if self._records.pop(jid, None) is not None else 0

    async def clear(self) -> None:
        self._records.clear()

    async def destroy(self) -> None:
        await self.clear()


class _PreKeyFake(WaPreKeyStore):
    def __init__(
        self,
        on_generate: Callable[[], Awaitable[None]] | None = None,
        on_consume: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self._on_generate = on_generate
        self._on_consume = on_consume

    async def put_pre_key(self, record: PreKeyRecord) -> None:
        return None

    async def get_or_gen_pre_keys(
        self,
        count: int | float,
        generator: Callable[[int], PreKeyRecord | Awaitable[PreKeyRecord]],
    ) -> list[PreKeyRecord]:
        if self._on_generate is not None:
            await self._on_generate()
        return []

    async def get_pre_key_by_id(self, key_id: int) -> PreKeyRecord | None:
        return None

    async def get_pre_keys_by_id(self, key_ids: list[int]) -> list[PreKeyRecord | None]:
        return []

    async def consume_pre_key_by_id(self, key_id: int) -> PreKeyRecord | None:
        if self._on_consume is not None:
            await self._on_consume()
        return None

    async def get_or_gen_single_pre_key(
        self, generator: Callable[[int], PreKeyRecord | Awaitable[PreKeyRecord]]
    ) -> PreKeyRecord:
        raise ValueError("unused")

    async def mark_key_as_uploaded(self, key_id: int) -> None:
        return None

    async def set_server_has_pre_keys(self, value: bool) -> None:
        return None

    async def get_server_has_pre_keys(self) -> bool:
        return False

    async def clear(self) -> None:
        return None


async def _noop_hook(record: Any) -> None:
    return None


async def test_message_lock_serializes_writes_on_the_same_key() -> None:
    in_flight = 0
    max_in_flight = 0

    async def on_upsert(record: WaStoredMessageRecord) -> None:
        nonlocal in_flight, max_in_flight
        if record.id != "same":
            return
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        await asyncio.sleep(0.02)
        in_flight -= 1

    store = WaMessageLock(_MessageFake(on_upsert))
    await asyncio.gather(
        *(
            asyncio.create_task(
                store.upsert(
                    WaStoredMessageRecord(id="same", thread_jid="t", from_me=True)
                )
            )
            for _ in range(3)
        )
    )
    assert max_in_flight == 1


async def test_message_lock_allows_parallel_writes_for_different_keys() -> None:
    in_flight = 0
    max_in_flight = 0

    async def on_upsert(record: WaStoredMessageRecord) -> None:
        nonlocal in_flight, max_in_flight
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        await asyncio.sleep(0.02)
        in_flight -= 1

    store = WaMessageLock(_MessageFake(on_upsert))
    await asyncio.gather(
        asyncio.create_task(
            store.upsert(WaStoredMessageRecord(id="a", thread_jid="t", from_me=True))
        ),
        asyncio.create_task(
            store.upsert(WaStoredMessageRecord(id="b", thread_jid="t", from_me=True))
        ),
    )
    assert max_in_flight == 2


class _CountingGetMessageStore(_MessageFake):
    def __init__(self) -> None:
        super().__init__(_noop_hook)
        self.reads = 0

    async def get_by_id(self, id: str) -> WaStoredMessageRecord | None:
        self.reads += 1
        return await super().get_by_id(id)


async def test_message_lock_keeps_reads_as_passthrough() -> None:
    inner = _CountingGetMessageStore()
    await WaMessageLock(inner).get_by_id("x")
    assert inner.reads == 1


async def test_privacy_token_lock_serializes_writes_on_the_same_jid() -> None:
    in_flight = 0
    max_in_flight = 0

    async def on_upsert(record: WaStoredPrivacyTokenRecord) -> None:
        nonlocal in_flight, max_in_flight
        if record.jid != "same@s.whatsapp.net":
            return
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        await asyncio.sleep(0.02)
        in_flight -= 1

    store = WaPrivacyTokenLock(_PrivacyTokenFake(on_upsert))
    await asyncio.gather(
        *(
            asyncio.create_task(store.upsert(_token("same@s.whatsapp.net")))
            for _ in range(3)
        )
    )
    assert max_in_flight == 1


async def test_privacy_token_lock_allows_parallel_writes_for_different_jids() -> None:
    in_flight = 0
    max_in_flight = 0

    async def on_upsert(record: WaStoredPrivacyTokenRecord) -> None:
        nonlocal in_flight, max_in_flight
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        await asyncio.sleep(0.02)
        in_flight -= 1

    store = WaPrivacyTokenLock(_PrivacyTokenFake(on_upsert))
    await asyncio.gather(
        asyncio.create_task(store.upsert(_token("a@s.whatsapp.net"))),
        asyncio.create_task(store.upsert(_token("b@s.whatsapp.net"))),
    )
    assert max_in_flight == 2


async def test_prekey_lock_lets_consume_run_while_generation_holds_the_lock() -> None:
    release_generation = asyncio.Event()
    generation_started = asyncio.Event()

    async def on_generate() -> None:
        generation_started.set()
        await release_generation.wait()

    store = WaPreKeyLock(_PreKeyFake(on_generate=on_generate))
    generation = asyncio.create_task(store.get_or_gen_pre_keys(8, _pre_key_record))
    await asyncio.wait_for(generation_started.wait(), timeout=5)

    # Shared with the generation lock this would deadlock; per-id it resolves.
    assert await store.consume_pre_key_by_id(5) is None

    release_generation.set()
    await generation


class _CountingSessionStore(WaSessionMemoryStore):
    def __init__(self) -> None:
        super().__init__()
        self.reads = 0

    async def get_session(self, address: Any) -> Any | None:
        self.reads += 1
        return await super().get_session(address)


class _CountingIdentityStore(WaIdentityMemoryStore):
    def __init__(self) -> None:
        super().__init__()
        self.reads = 0

    async def get_remote_identity(self, address: Any) -> bytes | None:
        self.reads += 1
        return await super().get_remote_identity(address)


class _CountingSenderKeyStore(SenderKeyMemoryStore):
    def __init__(self) -> None:
        super().__init__()
        self.reads = 0

    async def get_device_sender_key(self, group_id: str, sender: Any) -> Any | None:
        self.reads += 1
        return await super().get_device_sender_key(group_id, sender)


class _CountingPrivacyTokenStore(WaPrivacyTokenMemoryStore):
    def __init__(self) -> None:
        super().__init__()
        self.reads = 0

    async def get_by_jid(self, jid: str) -> WaStoredPrivacyTokenRecord | None:
        self.reads += 1
        return await super().get_by_jid(jid)


class _BatchTrackingSessionStore(WaSessionMemoryStore):
    def __init__(self) -> None:
        super().__init__()
        self.last_batch: list[Any] = []

    async def get_sessions_batch(self, addresses: Sequence[Any]) -> list[Any | None]:
        self.last_batch = list(addresses)
        return await super().get_sessions_batch(addresses)


def _expiry(clock: IdleSweepClock, ttl_ms: int | float = 1_000) -> IdleExpiry:
    return IdleExpiry(clock=clock, ttl_ms=ttl_ms)


async def test_session_cache_read_through_populates_l1() -> None:
    backend = _CountingSessionStore()
    await backend.set_session(_addr("a"), _sess(1))
    cache = with_session_cache(backend)

    assert await cache.get_session(_addr("a")) == _sess(1)
    assert backend.reads == 1
    assert await cache.get_session(_addr("a")) == _sess(1)
    assert backend.reads == 1


async def test_session_cache_write_through_serves_sets_from_l1() -> None:
    backend = _CountingSessionStore()
    cache = with_session_cache(backend)

    await cache.set_session(_addr("a"), _sess(2))
    assert await cache.get_session(_addr("a")) == _sess(2)
    assert backend.reads == 0


async def test_session_cache_delete_clears_the_l1_entry() -> None:
    backend = _CountingSessionStore()
    cache = with_session_cache(backend)

    await cache.set_session(_addr("a"), _sess(3))
    await cache.delete_session(_addr("a"))
    assert await cache.get_session(_addr("a")) is None
    assert backend.reads == 1


async def test_session_cache_has_no_negative_caching() -> None:
    backend = _CountingSessionStore()
    cache = with_session_cache(backend)

    assert await cache.get_session(_addr("a")) is None
    assert backend.reads == 1
    await backend.set_session(_addr("a"), _sess(4))
    assert await cache.get_session(_addr("a")) == _sess(4)
    assert backend.reads == 2


async def test_session_cache_batch_fetches_only_missing_addresses() -> None:
    backend = _BatchTrackingSessionStore()
    await backend.set_session(_addr("a"), _sess(1))
    await backend.set_session(_addr("b"), _sess(2))
    cache = with_session_cache(backend)

    await cache.get_session(_addr("a"))
    out = await cache.get_sessions_batch([_addr("a"), _addr("b")])
    assert list(out) == [_sess(1), _sess(2)]
    assert backend.last_batch == [_addr("b")]


async def test_identity_cache_read_through_then_write_through() -> None:
    backend = _CountingIdentityStore()
    await backend.set_remote_identity(_addr("a"), bytes([7]))
    cache = with_identity_cache(backend)

    assert await cache.get_remote_identity(_addr("a")) == bytes([7])
    assert backend.reads == 1
    assert await cache.get_remote_identity(_addr("a")) == bytes([7])
    assert backend.reads == 1

    await cache.set_remote_identity(_addr("b"), bytes([8]))
    assert await cache.get_remote_identity(_addr("b")) == bytes([8])
    assert backend.reads == 1


async def test_sender_key_cache_device_read_through_group_list_passthrough() -> None:
    backend = _CountingSenderKeyStore()
    await backend.upsert_sender_key(_SenderKey(group_id="g", sender=_addr("a")))
    cache = with_sender_key_cache(backend)

    assert await cache.get_device_sender_key("g", _addr("a")) is not None
    assert await cache.get_device_sender_key("g", _addr("a")) is not None
    assert backend.reads == 1

    await cache.get_group_sender_key_list("g")
    await cache.get_group_sender_key_list("g")
    # Group list always hits the backend: a partial point cache would under-report.
    assert backend.reads == 1


async def test_sender_key_cache_mark_forget_invalidates_the_l1_entry() -> None:
    backend = SenderKeyMemoryStore()
    await backend.upsert_sender_key(_SenderKey(group_id="g", sender=_addr("a")))
    cache = with_sender_key_cache(backend)

    await cache.get_device_sender_key("g", _addr("a"))
    deleted = await cache.mark_forget_sender_key("g", [_addr("a")])
    assert deleted > 0
    assert await cache.get_device_sender_key("g", _addr("a")) is None


async def test_privacy_token_cache_read_through() -> None:
    backend = _CountingPrivacyTokenStore()
    await backend.upsert(_token("j", tc_token=bytes([1])))
    cache = with_privacy_token_cache(backend)

    assert await cache.get_by_jid("j") is not None
    assert backend.reads == 1
    assert await cache.get_by_jid("j") is not None
    assert backend.reads == 1


async def test_privacy_token_cache_upsert_invalidates_for_merged_read() -> None:
    backend = WaPrivacyTokenMemoryStore()
    await backend.upsert(_token("j", tc_token=bytes([1])))
    cache = with_privacy_token_cache(backend)

    await cache.get_by_jid("j")
    await cache.upsert(_token("j", nct_salt=bytes([9])))

    merged = await cache.get_by_jid("j")
    assert merged is not None and merged.tc_token is not None
    assert merged.nct_salt is not None


async def test_session_cache_expired_l1_is_reread_used_one_stays_hit() -> None:
    clock = IdleSweepClock(1_000)
    backend = _CountingSessionStore()
    await backend.set_session(_addr("idle"), _sess(1))
    cache = with_session_cache(backend, None, _expiry(clock))

    await cache.set_session(_addr("hot"), _sess(2))
    await cache.get_session(_addr("idle"))
    assert backend.reads == 1

    clock.advance()
    await cache.get_session(_addr("hot"))
    clock.advance()

    assert await cache.get_session(_addr("hot")) == _sess(2)
    assert backend.reads == 1
    assert await cache.get_session(_addr("idle")) == _sess(1)
    # Backend still has it: expiry never touches backend rows.
    assert backend.reads == 2
    await cache.destroy()


async def test_idle_caches_reread_expired_l1_entries() -> None:
    clock = IdleSweepClock(1_000)
    expiry = _expiry(clock)
    identity = _CountingIdentityStore()
    sender_key = _CountingSenderKeyStore()
    privacy_token = _CountingPrivacyTokenStore()
    await identity.set_remote_identity(_addr("a"), bytes([7]))
    await sender_key.upsert_sender_key(_SenderKey(group_id="g", sender=_addr("a")))
    await privacy_token.upsert(_token("j", tc_token=bytes([1])))
    identity_cache = with_identity_cache(identity, None, expiry)
    sender_key_cache = with_sender_key_cache(sender_key, None, expiry)
    privacy_token_cache = with_privacy_token_cache(privacy_token, None, expiry)

    async def read_all() -> None:
        assert await identity_cache.get_remote_identity(_addr("a")) is not None
        assert await sender_key_cache.get_device_sender_key("g", _addr("a")) is not None
        assert await privacy_token_cache.get_by_jid("j") is not None

    def backend_reads() -> list[int]:
        return [identity.reads, sender_key.reads, privacy_token.reads]

    await read_all()
    await read_all()
    assert backend_reads() == [1, 1, 1]

    clock.advance()
    clock.advance()
    await read_all()
    assert backend_reads() == [2, 2, 2]

    await identity_cache.destroy()
    await sender_key_cache.destroy()
    await privacy_token_cache.destroy()


async def test_session_l1_hits_refresh_idle_entries_expire() -> None:
    clock = IdleSweepClock(1_000)
    backend = WaSessionMemoryStore()
    cache = with_session_cache(backend, None, _expiry(clock))
    for user in ["read", "batch", "has", "written", "idle"]:
        await cache.set_session(_addr(user), _sess(1))

    clock.advance()
    await cache.get_session(_addr("read"))
    await cache.get_sessions_batch([_addr("batch"), _addr("missing")])
    assert await cache.has_session(_addr("has")) is True
    await cache.set_sessions_batch(
        [_SessionEntry(address=_addr("written"), session=_sess(2))]
    )

    clock.advance()
    await backend.clear()
    assert list(
        await cache.get_sessions_batch(
            [_addr(u) for u in ["read", "batch", "has", "written", "idle"]]
        )
    ) == [_sess(1), _sess(1), _sess(1), _sess(2), None]
    await cache.destroy()


async def test_other_l1s_hits_refresh_idle_entries_expire() -> None:
    clock = IdleSweepClock(1_000)
    expiry = _expiry(clock)
    identity_backend = WaIdentityMemoryStore()
    sender_key_backend = SenderKeyMemoryStore()
    privacy_token_backend = WaPrivacyTokenMemoryStore()
    identity = with_identity_cache(identity_backend, None, expiry)
    sender_key = with_sender_key_cache(sender_key_backend, None, expiry)
    privacy_token = with_privacy_token_cache(privacy_token_backend, None, expiry)

    await identity.set_remote_identities(
        [
            _IdentityEntry(address=_addr("read"), identity_key=bytes([1])),
            _IdentityEntry(address=_addr("batch"), identity_key=bytes([2])),
            _IdentityEntry(address=_addr("idle"), identity_key=bytes([3])),
        ]
    )
    await sender_key.upsert_sender_key(_SenderKey(group_id="g", sender=_addr("read")))
    await sender_key.upsert_sender_key(_SenderKey(group_id="g", sender=_addr("idle")))
    await sender_key.upsert_sender_key_distributions(
        [
            _SenderKeyDistribution(group_id="g", sender=_addr("read")),
            _SenderKeyDistribution(group_id="g", sender=_addr("idle")),
        ]
    )
    await privacy_token_backend.upsert_batch([_token("read"), _token("idle")])
    await privacy_token.get_by_jid("read")
    await privacy_token.get_by_jid("idle")

    clock.advance()
    await identity.get_remote_identity(_addr("read"))
    await identity.get_remote_identities([_addr("batch")])
    await sender_key.get_device_sender_key("g", _addr("read"))
    await sender_key.get_device_sender_key_distributions("g", [_addr("read")])
    await privacy_token.get_by_jid("read")

    clock.advance()
    await identity_backend.clear()
    await sender_key_backend.clear()
    await privacy_token_backend.clear()
    assert list(
        await identity.get_remote_identities(
            [_addr("read"), _addr("batch"), _addr("idle")]
        )
    ) == [bytes([1]), bytes([2]), None]
    assert await sender_key.get_device_sender_key("g", _addr("read")) is not None
    assert await sender_key.get_device_sender_key("g", _addr("idle")) is None
    assert [
        record.sender.user if record is not None else None
        for record in await sender_key.get_device_sender_key_distributions(
            "g", [_addr("read"), _addr("idle")]
        )
    ] == ["read", None]
    assert await privacy_token.get_by_jid("read") is not None
    assert await privacy_token.get_by_jid("idle") is None
    await identity.destroy()
    await sender_key.destroy()
    await privacy_token.destroy()


async def test_session_l1_cap_evicts_lru_with_expiry_oldest_write_without() -> None:
    async def survivors(ttl_ms: float | None) -> list[str | None]:
        clock = IdleSweepClock(1_000)
        expiry = _expiry(clock, ttl_ms) if ttl_ms is not None else None
        backend = WaSessionMemoryStore()
        cache = with_session_cache(backend, 2, expiry)
        await cache.set_session(_addr("hot"), _sess(1))
        clock.advance()
        await cache.set_session(_addr("cold"), _sess(2))
        clock.advance()
        await cache.get_session(_addr("hot"))
        await cache.set_session(_addr("new"), _sess(3))

        await backend.clear()
        found = await cache.get_sessions_batch(
            [_addr("hot"), _addr("cold"), _addr("new")]
        )
        await cache.destroy()
        return [
            name if record is not None else None
            for record, name in zip(found, ["hot", "cold", "new"])
        ]

    assert await survivors(60_000) == ["hot", None, "new"]
    assert await survivors(None) == [None, "cold", "new"]


async def test_session_l1_wall_clock_jumps_neither_expire_nor_keep(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = [1_700_000_000.0]
    monkeypatch.setattr(time, "time", lambda: now[0])
    clock = IdleSweepClock(1_000)
    backend = WaSessionMemoryStore()
    cache = with_session_cache(backend, None, _expiry(clock))
    await cache.set_session(_addr("a"), _sess(1))
    await backend.clear()

    now[0] += 24 * 3_600
    clock.advance()
    assert await cache.get_session(_addr("a")) == _sess(1)

    now[0] -= 2 * 24 * 3_600
    clock.advance()
    assert await cache.get_session(_addr("a")) == _sess(1)
    clock.advance()
    clock.advance()
    assert await cache.get_session(_addr("a")) is None
    await cache.destroy()


async def test_destroy_takes_l1s_off_the_clock_and_empties_them() -> None:
    clock = IdleSweepClock(1_000)
    expiry = _expiry(clock, 60_000)
    session_backend = WaSessionMemoryStore()
    identity_backend = WaIdentityMemoryStore()
    sender_key_backend = SenderKeyMemoryStore()
    privacy_token_backend = WaPrivacyTokenMemoryStore()
    session = with_session_cache(session_backend, None, expiry)
    identity = with_identity_cache(identity_backend, None, expiry)
    sender_key = with_sender_key_cache(sender_key_backend, None, expiry)
    privacy_token = with_privacy_token_cache(privacy_token_backend, None, expiry)

    await session.set_session(_addr("a"), _sess(1))
    await identity.set_remote_identity(_addr("a"), bytes([1]))
    await sender_key.upsert_sender_key(_SenderKey(group_id="g", sender=_addr("a")))
    await sender_key.upsert_sender_key_distribution(
        _SenderKeyDistribution(group_id="g", sender=_addr("a"))
    )
    await privacy_token_backend.upsert(_token("a"))
    await privacy_token.get_by_jid("a")
    await session_backend.clear()
    await identity_backend.clear()
    await sender_key_backend.clear()
    await privacy_token_backend.clear()

    async def probe() -> list[bool]:
        return [
            await session.get_session(_addr("a")) is not None,
            await identity.get_remote_identity(_addr("a")) is not None,
            await sender_key.get_device_sender_key("g", _addr("a")) is not None,
            (await sender_key.get_device_sender_key_distributions("g", [_addr("a")]))[0]
            is not None,
            await privacy_token.get_by_jid("a") is not None,
        ]

    assert await probe() == [True, True, True, True, True]

    await session.destroy()
    await identity.destroy()
    await sender_key.destroy()
    clock.advance()
    assert clock.tick == 1

    await privacy_token.destroy()
    for _ in range(5):
        clock.advance()
    assert clock.tick == 1
    assert await probe() == [False, False, False, False, False]


def _unexpected_factory(session_id: str) -> Any:
    raise ValueError("not expected")


def _mock_auth_backend() -> WaStoreBackend:
    stores = {
        "auth": lambda session_id: _NullAuthStore(),
        "signal": _unexpected_factory,
        "pre_key": _unexpected_factory,
        "session": _unexpected_factory,
        "identity": _unexpected_factory,
        "sender_key": _unexpected_factory,
        "app_state": _unexpected_factory,
        "messages": _unexpected_factory,
        "threads": _unexpected_factory,
        "contacts": _unexpected_factory,
        "privacy_token": _unexpected_factory,
    }
    caches = {
        "retry": _unexpected_factory,
        "group_metadata": _unexpected_factory,
        "chat_metadata": _unexpected_factory,
        "device_list": _unexpected_factory,
        "message_secret": _unexpected_factory,
    }
    return WaStoreBackend(stores=stores, caches=caches)


class _NullAuthStore:
    async def load(self) -> WaAuthCredentials | None:
        return None

    async def save(self, credentials: WaAuthCredentials) -> None:
        return None

    async def clear(self) -> None:
        return None


def _credentials() -> WaAuthCredentials:
    return WaAuthCredentials(
        noise_key_pair=_key_pair(),
        registration_info=RegistrationInfo(
            registration_id=1, identity_key_pair=_key_pair()
        ),
        signed_pre_key=SignedPreKeyRecord(
            key_id=1, key_pair=_key_pair(), signature=bytes(64)
        ),
        adv_secret_key=bytes(32),
    )


_MEMORY_PROVIDERS = {
    "auth": "memory",
    "signal": "memory",
    "pre_key": "memory",
    "session": "memory",
    "identity": "memory",
    "sender_key": "memory",
    "app_state": "memory",
    "privacy_token": "memory",
    "messages": "memory",
    "threads": "memory",
    "contacts": "memory",
}

_NO_MEMORY_CACHES = {
    "retry": "none",
    "group_metadata": "none",
    "chat_metadata": "none",
    "device_list": "none",
    "message_secret": "none",
}


async def test_create_store_defaults_auth_to_in_memory() -> None:
    store = create_store(WaCreateStoreOptions())
    session = store.session("default")
    assert await session.auth.load() is None

    credentials = _credentials()
    await session.auth.save(credentials)
    assert await session.auth.load() == credentials
    await session.auth.clear()
    assert await session.auth.load() is None

    await store.destroy()


async def test_create_store_session_lifecycle_with_backend_and_memory() -> None:
    store = create_store(
        WaCreateStoreOptions(
            backends={"mock": _mock_auth_backend()},
            providers={"auth": "mock", **_MEMORY_PROVIDERS},
        )
    )

    session1 = store.session(" default ")
    session2 = store.session("default")
    assert session1 is session2
    with pytest.raises(ValueError, match="sessionId must be a non-empty string"):
        store.session("   ")

    await session1.messages.upsert(
        WaStoredMessageRecord(id="m1", thread_jid="thread-1", from_me=True)
    )
    assert await session1.messages.get_by_id("m1") is not None

    await store.destroy_caches()
    await store.destroy()
    with pytest.raises(ValueError, match="store has been destroyed"):
        store.session("x")


async def test_create_store_session_destroy_releases_id_for_reacquire() -> None:
    store = create_store(WaCreateStoreOptions())
    first = store.session("repair")
    await first.sender_key.get_group_sender_key_list("123@g.us")

    first_destroy = first.destroy()
    assert first.destroy() is first_destroy

    second = store.session("repair")
    assert second is not first

    await first_destroy
    with pytest.raises(ValueError, match="shared-exclusive gate is closed"):
        await first.sender_key.get_group_sender_key_list("123@g.us")
    await second.sender_key.get_group_sender_key_list("123@g.us")
    await second.device_list.get_user_devices_batch(["555@s.whatsapp.net"])
    await second.group_metadata.get_group_metadata("123@g.us")

    await store.destroy()


async def test_create_store_destroy_caches_keeps_session_usable() -> None:
    store = create_store(WaCreateStoreOptions())
    session = store.session("caches")
    # Memory backends consume their own snapshot shape (with write-time
    # expiry), so the memory type is passed; the lock boundary is
    # contract-typed.
    await session.group_metadata.upsert_group_metadata(
        WaGroupMetadataMemoryStoreRecord(
            group_jid="123@g.us",
            participants=("555@s.whatsapp.net",),
            updated_at_ms=int(time.time() * 1000),
        )
    )
    stale_group_metadata = session.group_metadata

    await asyncio.gather(session.destroy_caches(), session.destroy_caches())

    assert store.session("caches") is session
    with pytest.raises(ValueError, match="shared-exclusive gate is closed"):
        await stale_group_metadata.get_group_metadata("123@g.us")
    assert await session.group_metadata.get_group_metadata("123@g.us") is None
    await session.group_metadata.upsert_group_metadata(
        WaGroupMetadataMemoryStoreRecord(
            group_jid="123@g.us",
            participants=("555@s.whatsapp.net",),
            updated_at_ms=int(time.time() * 1000),
        )
    )
    assert await session.group_metadata.get_group_metadata("123@g.us") is not None
    await session.sender_key.get_group_sender_key_list("123@g.us")

    await store.destroy()


async def test_create_store_destroy_caches_rejects_but_swaps_fresh() -> None:
    clear_calls = 0

    class _FailingGroupMetadataStore:
        async def upsert_group_metadata(self, snapshot: Any) -> None:
            return None

        async def get_group_metadata(
            self, group_jid: str, now_ms: int | None = None
        ) -> Any | None:
            return None

        async def delete_group_metadata(self, group_jid: str) -> int:
            return 0

        async def cleanup_expired(self, now_ms: int) -> int:
            return 0

        async def clear(self) -> None:
            nonlocal clear_calls
            clear_calls += 1
            raise ValueError("clear boom")

    failing = WaStoreBackend(
        stores=dict(_mock_auth_backend().stores),
        caches={
            **dict(_mock_auth_backend().caches),
            "group_metadata": lambda session_id: _FailingGroupMetadataStore(),
        },
    )
    store = create_store(
        WaCreateStoreOptions(
            backends={"failing": failing},
            providers={
                **_MEMORY_PROVIDERS,
                "messages": "none",
                "threads": "none",
                "contacts": "none",
            },
            cache_providers={"group_metadata": "failing"},
        )
    )
    session = store.session("x")

    with pytest.raises(ValueError, match="teardown failure"):
        await session.destroy_caches()
    assert clear_calls == 1

    assert store.session("x") is session
    assert await session.group_metadata.get_group_metadata("123@g.us") is None
    await session.retry.clear()

    await store.destroy()
    assert clear_calls == 2


async def test_create_store_defaults_device_list_cache_to_memory() -> None:
    store = create_store(WaCreateStoreOptions())
    session = store.session("devices")
    await session.device_list.upsert_user_devices_batch(
        [
            WaDeviceListMemoryStoreRecord(
                user_jid="555@s.whatsapp.net",
                device_jids=("555:1@s.whatsapp.net",),
                updated_at_ms=int(time.time() * 1000),
            )
        ]
    )
    (snapshot,) = await session.device_list.get_user_devices_batch(
        ["555@s.whatsapp.net"]
    )
    assert snapshot is not None
    assert list(snapshot.device_jids) == ["555:1@s.whatsapp.net"]
    await store.destroy()


def test_create_store_rejects_unknown_backend_name() -> None:
    store = create_store(
        WaCreateStoreOptions(
            backends={"db": _mock_auth_backend()},
            providers={**_MEMORY_PROVIDERS, "auth": "unknown"},
        )
    )
    with pytest.raises(ValueError, match="unknown backend"):
        store.session("x")


def test_create_store_throws_when_backends_set_but_providers_omit_domains() -> None:
    with pytest.raises(
        ValueError,
        match=(
            r"Missing: providers\.signal.*providers\.pre_key.*providers\.session.*"
            r"providers\.identity.*providers\.sender_key.*providers\.app_state.*"
            r"providers\.messages.*providers\.threads.*providers\.contacts.*"
            r"providers\.privacy_token"
        ),
    ):
        create_store(
            WaCreateStoreOptions(
                backends={"mock": _mock_auth_backend()},
                providers={"auth": "mock"},
            )
        )


def test_create_store_allows_omitting_cache_providers_with_backends() -> None:
    store = create_store(
        WaCreateStoreOptions(
            backends={"mock": _mock_auth_backend()},
            providers={**_MEMORY_PROVIDERS, "auth": "mock"},
        )
    )
    session = store.session("x")
    assert session.retry is not None
    assert session.group_metadata is not None
    assert session.device_list is not None
    assert session.message_secret is not None


def _signal_backend() -> WaStoreBackend:
    return WaStoreBackend(
        stores={
            "session": lambda session_id: WaSessionMemoryStore(),
            "identity": lambda session_id: WaIdentityMemoryStore(),
            "sender_key": lambda session_id: SenderKeyMemoryStore(),
            "privacy_token": lambda session_id: WaPrivacyTokenMemoryStore(),
        },
        caches={},
    )


_SIGNAL_ON_BACKEND = {
    "auth": "memory",
    "signal": "memory",
    "pre_key": "memory",
    "session": "backend",
    "identity": "backend",
    "sender_key": "backend",
    "app_state": "memory",
    "privacy_token": "backend",
    "messages": "none",
    "threads": "none",
    "contacts": "none",
}


def test_create_store_rejects_too_small_cache_layer_ttl() -> None:
    for session_ms in (0, 999, 1_500.5, math.nan, 2**53):
        with pytest.raises(
            ValueError,
            match=r"cacheLayer\.ttlMs\.sessionMs must be a safe integer >= 1000",
        ):
            create_store(
                WaCreateStoreOptions(
                    cache_layer=WaCacheLayerOptions(
                        session=True, ttl_ms={"sessionMs": session_ms}
                    )
                )
            )
    with pytest.raises(
        ValueError,
        match=r"cacheLayer\.ttlMs\.privacyTokenMs must be a safe integer >= 1000",
    ):
        create_store(
            WaCreateStoreOptions(
                cache_layer=WaCacheLayerOptions(ttl_ms={"privacyTokenMs": 1})
            )
        )
    create_store(
        WaCreateStoreOptions(
            backends={"backend": _signal_backend()},
            providers=dict(_SIGNAL_ON_BACKEND),
            cache_layer=WaCacheLayerOptions(session=True, ttl_ms={"sessionMs": 1_000}),
        )
    )


def test_create_store_warns_about_cache_layer_ttl_without_l1() -> None:
    warnings: list[tuple[str, dict[str, Any] | None]] = []

    class _RecordingLogger:
        @property
        def level(self) -> str:
            return "warn"

        def trace(self, message: str, context: dict[str, Any] | None = None) -> None:
            return None

        def debug(self, message: str, context: dict[str, Any] | None = None) -> None:
            return None

        def info(self, message: str, context: dict[str, Any] | None = None) -> None:
            return None

        def warn(self, message: str, context: dict[str, Any] | None = None) -> None:
            warnings.append((message, context))

        def error(self, message: str, context: dict[str, Any] | None = None) -> None:
            return None

        def child(self, bindings: dict[str, Any], level: str | None = None) -> Logger:
            return self

    logger = _RecordingLogger()
    create_store(
        WaCreateStoreOptions(
            backends={"backend": _signal_backend()},
            providers={**_SIGNAL_ON_BACKEND, "identity": "memory"},
            cache_layer=WaCacheLayerOptions(
                session=True,
                identity=True,
                ttl_ms={
                    "sessionMs": 5_000,
                    "identityMs": 5_000,
                    "senderKeyMs": 5_000,
                    "privacyTokenMs": 5_000,
                },
            ),
            logger=logger,
        )
    )
    create_store(
        WaCreateStoreOptions(
            cache_layer=WaCacheLayerOptions(session=True, ttl_ms={"sessionMs": 5_000}),
            logger=logger,
        )
    )

    message = "cacheLayer ttl ignored: domain has no L1"
    assert warnings == [
        (
            message,
            {"domain": "identity", "cached": True, "provider": "memory"},
        ),
        (
            message,
            {"domain": "sender_key", "cached": False, "provider": "backend"},
        ),
        (
            message,
            {"domain": "privacy_token", "cached": False, "provider": "backend"},
        ),
        (
            message,
            {"domain": "session", "cached": True, "provider": "memory"},
        ),
    ]


@dataclass
class _ScheduledTimer:
    delay: float
    cancelled: bool = False


class _CallLaterSpy:
    def __init__(self) -> None:
        self.scheduled: list[_ScheduledTimer] = []

    def __call__(
        self, delay: float, callback: Callable[..., object], *args: object
    ) -> Any:
        timer = _ScheduledTimer(delay=delay)
        self.scheduled.append(timer)

        class _Handle:
            def cancel(self) -> None:
                timer.cancelled = True

        return _Handle()

    def running(self) -> list[float]:
        return [timer.delay for timer in self.scheduled if not timer.cancelled]


async def test_create_store_runs_one_l1_timer_per_store(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spy = _CallLaterSpy()
    loop = asyncio.get_running_loop()
    monkeypatch.setattr(loop, "call_later", spy)
    store = create_store(
        WaCreateStoreOptions(
            backends={"backend": _signal_backend()},
            providers=dict(_SIGNAL_ON_BACKEND),
            cache_providers=dict(_NO_MEMORY_CACHES),
            cache_layer=WaCacheLayerOptions(
                session=True,
                identity=True,
                sender_key=True,
                privacy_token=True,
                ttl_ms={
                    "sessionMs": 30 * 60_000,
                    "identityMs": 120_000,
                    "senderKeyMs": 5_000,
                    "privacyTokenMs": 60_000,
                },
            ),
        )
    )
    assert spy.running() == []

    first = store.session("a")
    store.session("b")
    store.session("c")
    assert spy.running() == [2.5]

    await first.destroy()
    await store.session("b").destroy()
    assert spy.running() == [2.5]
    await store.session("c").destroy()
    assert spy.running() == []

    store.session("d")
    assert spy.running() == [2.5]
    await store.destroy()
    assert spy.running() == []


async def test_create_store_applies_cache_layer_ttl_to_backend_l1(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clocks: list[IdleSweepClock] = []
    real_register = IdleSweepClock.register

    def spy_register(
        self: IdleSweepClock, sweep: Callable[[int], None]
    ) -> Callable[[], None]:
        clocks.append(self)
        return real_register(self, sweep)

    monkeypatch.setattr(IdleSweepClock, "register", spy_register)

    class _CountingSessionStore(WaSessionMemoryStore):
        def __init__(self) -> None:
            super().__init__()
            self.reads = 0

        async def get_session(self, address: Any) -> Any | None:
            self.reads += 1
            return await super().get_session(address)

    backend_sessions = _CountingSessionStore()
    store = create_store(
        WaCreateStoreOptions(
            backends={
                "counting": WaStoreBackend(
                    stores={"session": lambda session_id: backend_sessions},
                    caches={},
                )
            },
            providers={
                **_MEMORY_PROVIDERS,
                "session": "counting",
                "messages": "none",
                "threads": "none",
                "contacts": "none",
            },
            cache_layer=WaCacheLayerOptions(session=True, ttl_ms={"sessionMs": 1_000}),
        )
    )
    session = store.session("s")
    address = _addr("peer")
    record = {"marker": 1}

    (clock,) = clocks
    await session.session.set_session(address, record)  # write-through fills the L1
    clock.advance()
    assert await session.session.get_session(address) == record
    assert backend_sessions.reads == 0

    clock.advance()
    clock.advance()  # untouched for two ticks: the L1 drops it, the row stays
    assert await session.session.get_session(address) == record
    assert backend_sessions.reads == 1

    await store.destroy()


async def test_create_store_rejects_non_positive_privacy_token_limit() -> None:
    store = create_store(
        WaCreateStoreOptions(
            backends={"backend": _signal_backend()},
            providers=dict(_SIGNAL_ON_BACKEND),
            cache_layer=WaCacheLayerOptions(
                privacy_token=True, limits={"privacyToken": 0}
            ),
        )
    )
    with pytest.raises(
        ValueError,
        match=r"WaPrivacyTokenMemoryStore\.maxEntries must be a positive safe integer",
    ):
        store.session("s")

    # NaN surfaces the sibling coercion message ("cannot convert float NaN"),
    # not the TS "positive safe integer" text, so only the type is asserted.
    store_nan = create_store(
        WaCreateStoreOptions(
            backends={"backend": _signal_backend()},
            providers=dict(_SIGNAL_ON_BACKEND),
            cache_layer=WaCacheLayerOptions(
                privacy_token=True, limits={"privacyToken": math.nan}
            ),
        )
    )
    with pytest.raises(ValueError):
        store_nan.session("s")


async def test_session_destroy_leaves_shared_backend_stores_intact() -> None:
    sessions = WaSessionMemoryStore()
    identities = WaIdentityMemoryStore()
    sender_keys = SenderKeyMemoryStore()
    shared = WaStoreBackend(
        stores={
            "session": lambda session_id: sessions,
            "identity": lambda session_id: identities,
            "sender_key": lambda session_id: sender_keys,
        },
        caches={},
    )
    address = _addr("peer")
    sender_key = _SenderKey(group_id="g", sender=address)
    with_l1 = WaCacheLayerOptions(
        session=True,
        identity=True,
        sender_key=True,
        ttl_ms={"sessionMs": 60_000, "identityMs": 60_000, "senderKeyMs": 60_000},
    )

    for session_id, cache_layer in (("plain", None), ("cached", with_l1)):
        store = create_store(
            WaCreateStoreOptions(
                backends={"shared": shared},
                providers={
                    **_SIGNAL_ON_BACKEND,
                    "session": "shared",
                    "identity": "shared",
                    "sender_key": "shared",
                    "privacy_token": "memory",
                },
                cache_layer=cache_layer,
            )
        )
        session = store.session(session_id)
        await session.session.set_session(address, {"marker": session_id})
        await session.identity.set_remote_identity(address, bytes([7]))
        await session.sender_key.upsert_sender_key(sender_key)
        await session.destroy()

        assert await sessions.get_session(address) is not None
        assert await identities.get_remote_identity(address) is not None
        assert await sender_keys.get_device_sender_key("g", address) is not None
        await store.destroy()


async def test_partial_backend_serves_what_it_declares() -> None:
    store = create_store(
        WaCreateStoreOptions(
            backends={"vault": _mock_auth_backend()},
            providers={
                "auth": "vault",
                **_MEMORY_PROVIDERS,
                "messages": "none",
                "threads": "none",
                "contacts": "none",
            },
        )
    )
    session = store.session("typing-partial")
    assert await session.auth.load() is None
    assert await session.messages.get_by_id("missing") is None
    await store.destroy()


def test_full_backend_is_nameable_on_every_domain() -> None:
    def failing(name: str) -> Callable[[str], Any]:
        def build(session_id: str) -> Any:
            raise ValueError(f"not expected: {name}")

        return build

    full = WaStoreBackend(
        stores={
            "auth": lambda session_id: _NullAuthStore(),
            "signal": failing("signal"),
            "pre_key": failing("pre_key"),
            "session": failing("session"),
            "identity": failing("identity"),
            "sender_key": failing("sender_key"),
            "app_state": failing("app_state"),
            "messages": failing("messages"),
            "threads": failing("threads"),
            "contacts": failing("contacts"),
            "privacy_token": failing("privacy_token"),
        },
        caches={
            "retry": failing("retry"),
            "group_metadata": failing("group_metadata"),
            "chat_metadata": failing("chat_metadata"),
            "device_list": failing("device_list"),
            "message_secret": failing("message_secret"),
        },
    )
    store = create_store(
        WaCreateStoreOptions(
            backends={"sql": full},
            providers={
                "auth": "sql",
                "signal": "sql",
                "pre_key": "sql",
                "session": "sql",
                "identity": "sql",
                "sender_key": "sql",
                "app_state": "sql",
                "privacy_token": "sql",
                "messages": "sql",
                "threads": "sql",
                "contacts": "sql",
            },
            cache_providers={"retry": "sql"},
        )
    )
    assert store is not None
    # Provider routing reaches the named backend per domain: the first
    # persistent domain past auth raises from its failing factory.
    with pytest.raises(ValueError, match="not expected"):
        store.session("s")
