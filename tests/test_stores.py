"""Shared behavior suite for the public stores (memory/sqlite/json-file).

Every test runs against all three backends via the ``store`` fixture, so
the durable backends must match the in-memory behavior: persist/load
round-trips per domain, ``clear``, TTL/expiry handling, and a
concurrency smoke test. No network access.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from zapy._auth.types import WaAuthCredentials
from zapy._crypto.curves.types import SignalKeyPair
from zapy._signal.types import (
    PreKeyRecord,
    RegistrationInfo,
    SignalAddress,
    SignedPreKeyRecord,
)
from zapy._store.contracts.appstate import (
    WaAppStateCollectionStateUpdate,
    WaAppStateSyncKey,
)
from zapy._store.contracts.chat_metadata import WaChatMetadataSnapshot
from zapy._store.contracts.contact import WaStoredContactRecord
from zapy._store.contracts.device_list import WaDeviceListSnapshot
from zapy._store.contracts.group_metadata import WaGroupMetadataSnapshot
from zapy._store.contracts.message import WaStoredMessageRecord
from zapy._store.contracts.message_secret import (
    WaMessageSecretEntry,
    WaMessageSecretEntryWithId,
)
from zapy._store.contracts.privacy_token import WaStoredPrivacyTokenRecord
from zapy._store.contracts.retry import WaRetryRequesterStatus
from zapy._store.contracts.sender_key import WaGroupSenderKeyList
from zapy._store.contracts.thread import WaStoredThreadRecord
from zapy._store.create_store import WaCreateStoreOptions, create_store
from zapy.stores.base import (
    CACHE_BACKEND_DOMAINS,
    STORE_BACKEND_DOMAINS,
    decode_jsonable,
    encode_jsonable,
)
from zapy.stores.json_file import JsonFileStore
from zapy.stores.memory import MemoryStore
from zapy.stores.sqlite import SqliteStore

StoreType = MemoryStore | SqliteStore | JsonFileStore


@dataclass(frozen=True, slots=True)
class _FakeSession:
    """Opaque session payload exercising ``Any``-typed domains."""

    blob: bytes


@dataclass(frozen=True, slots=True)
class _SessionEntry:
    """One ``set_sessions_batch`` entry."""

    address: SignalAddress
    session: _FakeSession


@dataclass(frozen=True, slots=True)
class _IdentityEntry:
    """One ``set_remote_identities`` entry."""

    address: SignalAddress
    identity_key: bytes


@dataclass(frozen=True, slots=True)
class _SenderRecord:
    """Opaque sender-key/distribution record."""

    group_id: str
    sender: SignalAddress
    chain: bytes


@dataclass(slots=True)
class _RetryMessage:
    """Opaque outbound retry record (mutable, like the repo's own tests)."""

    message_id: str
    eligible_requester_device_jids: list[str] | None
    delivered_requester_device_jids: list[str] | None
    state: str
    updated_at_ms: int
    expires_at_ms: int


def _make_store(kind: str, tmp_path: Path) -> StoreType:
    """Build a fresh backend of ``kind`` rooted at ``tmp_path``."""
    if kind == "sqlite":
        return SqliteStore(tmp_path / "store.sqlite")
    if kind == "json":
        return JsonFileStore(tmp_path / "store.json")
    return MemoryStore()


def _reopen_store(kind: str, tmp_path: Path) -> StoreType | None:
    """Reopen the durable backend; ``None`` for memory (not durable)."""
    if kind == "sqlite":
        return SqliteStore(tmp_path / "store.sqlite")
    if kind == "json":
        return JsonFileStore(tmp_path / "store.json")
    return None


@pytest.fixture(params=["memory", "sqlite", "json"])
def kind(request: pytest.FixtureRequest) -> str:
    """Backend under test: ``memory``, ``sqlite`` or ``json``."""
    return str(request.param)


@pytest.fixture()
def store(kind: str, tmp_path: Path) -> StoreType:
    """Fresh backend of the parametrized kind."""
    return _make_store(kind, tmp_path)


def _key_pair(seed: int) -> SignalKeyPair:
    """Deterministic 32-byte test key pair."""
    raw = bytes([seed % 256]) * 32
    return SignalKeyPair(pub_key=b"p" + raw[1:], priv_key=raw)


def _make_credentials() -> WaAuthCredentials:
    """Minimal valid credentials for round-trip tests."""
    pair = _key_pair(7)
    return WaAuthCredentials(
        noise_key_pair=pair,
        registration_info=RegistrationInfo(registration_id=42, identity_key_pair=pair),
        signed_pre_key=SignedPreKeyRecord(
            key_id=3, key_pair=pair, signature=b"signature"
        ),
        adv_secret_key=b"adv-secret-key-32-bytes!!" + b"012345678",
        me_jid="123@s.whatsapp.net",
        device_info={"platform": "test"},
    )


def _sync_id(device: int, epoch: int) -> bytes:
    """Six-byte sync-key id with the given device id and epoch."""
    return bytes(
        [
            (device >> 8) & 0xFF,
            device & 0xFF,
            (epoch >> 24) & 0xFF,
            (epoch >> 16) & 0xFF,
            (epoch >> 8) & 0xFF,
            epoch & 0xFF,
        ]
    )


def _gen_pre_key(key_id: int) -> PreKeyRecord:
    """Synchronous pre-key generator for tests."""
    return PreKeyRecord(key_id=key_id, key_pair=_key_pair(key_id))


async def _agen_pre_key(key_id: int) -> PreKeyRecord:
    """Async pre-key generator for tests."""
    return PreKeyRecord(key_id=key_id, key_pair=_key_pair(key_id))


async def test_auth_round_trip(store: StoreType) -> None:
    """Auth credentials persist, load back equal, and clear."""
    assert await store.auth.load() is None
    creds = _make_credentials()
    await store.auth.save(creds)
    assert await store.auth.load() == creds
    await store.auth.clear()
    assert await store.auth.load() is None


async def test_signal_round_trip(store: StoreType) -> None:
    """Registration info, signed pre-key and rotation ts round-trip."""
    assert await store.signal.get_registration_info() is None
    assert await store.signal.get_signed_pre_key() is None
    pair = _key_pair(11)
    info = RegistrationInfo(registration_id=9, identity_key_pair=pair)
    record = SignedPreKeyRecord(key_id=4, key_pair=pair, signature=b"sig4")
    await store.signal.set_registration_info(info)
    await store.signal.set_signed_pre_key(record)
    await store.signal.set_signed_pre_key_rotation_ts(1234)
    assert await store.signal.get_registration_info() == info
    assert await store.signal.get_signed_pre_key() == record
    assert await store.signal.get_signed_pre_key_by_id(4) == record
    assert await store.signal.get_signed_pre_key_by_id(5) is None
    assert await store.signal.get_signed_pre_key_rotation_ts() == 1234
    await store.signal.set_signed_pre_key_rotation_ts(None)
    assert await store.signal.get_signed_pre_key_rotation_ts() is None
    await store.signal.clear()
    assert await store.signal.get_registration_info() is None
    assert await store.signal.get_signed_pre_key() is None


async def test_prekey_flow(store: StoreType) -> None:
    """Put/get/consume/generate/upload/flag behave like the memory backend."""
    record5 = PreKeyRecord(key_id=5, key_pair=_key_pair(5))
    await store.pre_key.put_pre_key(record5)
    assert await store.pre_key.get_pre_key_by_id(5) == record5
    assert await store.pre_key.get_pre_keys_by_id([5, 6]) == [record5, None]
    assert await store.pre_key.consume_pre_key_by_id(5) == record5
    assert await store.pre_key.consume_pre_key_by_id(5) is None
    assert await store.pre_key.get_server_has_pre_keys() is False
    await store.pre_key.set_server_has_pre_keys(True)
    assert await store.pre_key.get_server_has_pre_keys() is True

    calls: list[int] = []

    def gen(key_id: int) -> PreKeyRecord:
        calls.append(key_id)
        return _gen_pre_key(key_id)

    made = await store.pre_key.get_or_gen_pre_keys(2, gen)
    assert [record.key_id for record in made] == [1, 2]
    assert calls == [1, 2]
    await store.pre_key.mark_key_as_uploaded(2)
    single = await store.pre_key.get_or_gen_single_pre_key(gen)
    assert single.key_id == 3
    assert calls == [1, 2, 3]
    with pytest.raises(ValueError):
        await store.pre_key.mark_key_as_uploaded(99)
    await store.pre_key.clear()
    assert await store.pre_key.get_pre_key_by_id(1) is None
    assert await store.pre_key.get_server_has_pre_keys() is False
    made_async = await store.pre_key.get_or_gen_pre_keys(1, _agen_pre_key)
    assert [record.key_id for record in made_async] == [1]


async def test_prekey_invalid_count(store: StoreType) -> None:
    """Invalid generate counts raise like the memory backend."""
    for bad in (0, -2, True, 1.5):
        with pytest.raises(ValueError):
            await store.pre_key.get_or_gen_pre_keys(bad, _gen_pre_key)


async def test_session_identity_flow(store: StoreType) -> None:
    """Sessions and identities persist per address key."""
    alice = SignalAddress(user="alice", device=1)
    bob = SignalAddress(user="bob", device=2, server="s.whatsapp.net")
    await store.session.set_session(alice, _FakeSession(blob=b"a"))
    assert await store.session.has_session(alice) is True
    assert await store.session.has_session(bob) is False
    assert await store.session.get_session(alice) == _FakeSession(blob=b"a")
    assert await store.session.has_sessions([alice, bob]) == [True, False]
    assert await store.session.get_sessions_batch([alice, bob]) == [
        _FakeSession(blob=b"a"),
        None,
    ]
    await store.session.set_sessions_batch(
        [_SessionEntry(address=bob, session=_FakeSession(blob=b"b"))]
    )
    assert await store.session.get_session(bob) == _FakeSession(blob=b"b")
    await store.session.delete_session(alice)
    assert await store.session.get_session(alice) is None

    await store.identity.set_remote_identity(alice, b"ik-alice")
    await store.identity.set_remote_identities(
        [_IdentityEntry(address=bob, identity_key=b"ik-bob")]
    )
    assert await store.identity.get_remote_identity(alice) == b"ik-alice"
    assert await store.identity.get_remote_identities([alice, bob]) == [
        b"ik-alice",
        b"ik-bob",
    ]
    await store.session.clear()
    await store.identity.clear()
    assert await store.identity.get_remote_identity(alice) is None


async def test_sender_key_flow(store: StoreType) -> None:
    """Sender keys and distributions round-trip per group and device."""
    group = "group@g.us"
    alice = SignalAddress(user="alice", device=1)
    bob = SignalAddress(user="bob", device=2)
    key = _SenderRecord(group_id=group, sender=alice, chain=b"c1")
    dist = _SenderRecord(group_id=group, sender=bob, chain=b"d1")
    await store.sender_key.upsert_sender_key(key)
    await store.sender_key.upsert_sender_key_distribution(dist)
    await store.sender_key.upsert_sender_key_distributions(
        [_SenderRecord(group_id=group, sender=alice, chain=b"d2")]
    )
    bundle = await store.sender_key.get_group_sender_key_list(group)
    assert bundle == WaGroupSenderKeyList(
        sk_list=[key],
        sk_distrib_list=[
            dist,
            _SenderRecord(group_id=group, sender=alice, chain=b"d2"),
        ],
    )
    assert await store.sender_key.get_device_sender_key(group, alice) == key
    distribs = await store.sender_key.get_device_sender_key_distributions(
        group, [bob, alice]
    )
    assert distribs[0] == dist
    assert distribs[1] is not None
    assert await store.sender_key.delete_device_sender_key(alice, group) == 2
    assert await store.sender_key.get_device_sender_key(group, alice) is None
    assert await store.sender_key.mark_forget_sender_key(group, [bob]) == 1
    assert await store.sender_key.get_group_sender_key_list(group) == (
        WaGroupSenderKeyList(sk_list=[], sk_distrib_list=[])
    )
    await store.sender_key.clear()


async def test_appstate_flow(store: StoreType) -> None:
    """Sync keys and collections behave like the memory backend."""
    key1 = WaAppStateSyncKey(key_id=_sync_id(1, 1), key_data=b"one", timestamp=1)
    key2 = WaAppStateSyncKey(key_id=_sync_id(1, 2), key_data=b"two", timestamp=2)
    assert await store.app_state.upsert_sync_keys([key1, key2]) == 2
    assert await store.app_state.upsert_sync_keys([key1]) == 0
    key1_new = WaAppStateSyncKey(key_id=key1.key_id, key_data=b"one-x", timestamp=3)
    assert await store.app_state.upsert_sync_keys([key1_new]) == 1
    assert await store.app_state.get_sync_keys_batch([key1.key_id, b"nope"]) == [
        key1_new,
        None,
    ]
    assert await store.app_state.get_sync_key_data(key1.key_id) == b"one-x"
    assert await store.app_state.get_sync_key_data_batch([key2.key_id]) == [b"two"]
    assert await store.app_state.get_active_sync_key() == key2

    collection = "contacts"
    assert (await store.app_state.get_collection_state(collection)).initialized is False
    await store.app_state.set_collection_states(
        [
            WaAppStateCollectionStateUpdate(
                collection=collection,
                version=5,
                hash=b"hash1234",
                index_value_map={"i": b"v"},
            )
        ]
    )
    updated = await store.app_state.get_collection_state(collection)
    assert (updated.initialized, updated.version) == (True, 5)
    assert updated.index_value_map == {"i": b"v"}
    states = await store.app_state.get_collection_states([collection, "other"])
    assert [state.version for state in states] == [5, 0]
    exported = await store.app_state.export_data()
    assert {key.key_data for key in exported.keys} == {b"one-x", b"two"}
    assert exported.collections[collection].version == 5
    await store.app_state.clear()
    assert (await store.app_state.get_collection_state(collection)).initialized is False


async def test_message_flow(store: StoreType) -> None:
    """Archive upsert/get/list/delete with newest-first ordering."""
    first = WaStoredMessageRecord(
        id="m1", thread_jid="t1", from_me=True, timestamp_ms=1, message_bytes=b"a"
    )
    second = WaStoredMessageRecord(
        id="m2", thread_jid="t1", from_me=False, timestamp_ms=2, message_bytes=b"b"
    )
    third = WaStoredMessageRecord(
        id="m3", thread_jid="t1", from_me=True, timestamp_ms=3, message_bytes=b"c"
    )
    other = WaStoredMessageRecord(
        id="m4", thread_jid="t2", from_me=True, timestamp_ms=10
    )
    timeless = WaStoredMessageRecord(id="m5", thread_jid="t1", from_me=True)
    await store.messages.upsert_batch([first, second, third, other, timeless])
    assert await store.messages.get_by_id("m2") == second
    assert await store.messages.get_by_id("missing") is None
    assert [record.id for record in await store.messages.list_by_thread("t1")] == [
        "m3",
        "m2",
        "m1",
        "m5",
    ]
    assert [
        record.id for record in await store.messages.list_by_thread("t1", limit=2)
    ] == ["m3", "m2"]
    assert [
        record.id
        for record in await store.messages.list_by_thread("t1", before_timestamp_ms=3)
    ] == ["m2", "m1"]
    assert await store.messages.delete_by_id("m1") == 1
    assert await store.messages.delete_by_id("m1") == 0
    with pytest.raises(ValueError):
        await store.messages.list_by_thread("t1", limit=0)
    await store.messages.clear()
    assert await store.messages.list_by_thread("t1") == []


async def test_thread_flow(store: StoreType) -> None:
    """Thread archive keeps insertion order and supports limits."""
    first = WaStoredThreadRecord(jid="t1", name="T1", unread_count=2)
    second = WaStoredThreadRecord(jid="t2", name="T2", pinned=1)
    await store.threads.upsert(first)
    await store.threads.upsert_batch([second])
    assert await store.threads.get_by_jid("t1") == first
    assert await store.threads.get_by_jid("missing") is None
    assert [thread.jid for thread in await store.threads.list()] == ["t1", "t2"]
    assert [thread.jid for thread in await store.threads.list(limit=1)] == ["t1"]
    assert await store.threads.delete_by_jid("t1") == 1
    assert await store.threads.get_by_jid("t1") is None
    await store.threads.clear()
    assert await store.threads.list() == []


async def test_contact_flow(store: StoreType) -> None:
    """Contacts merge on upsert and resolve PN-form lookups."""
    lid_jid = "111:22@lid"
    pn_jid = "123@s.whatsapp.net"
    await store.contacts.upsert(
        WaStoredContactRecord(jid=lid_jid, last_updated_ms=1, display_name="Alice")
    )
    await store.contacts.upsert(
        WaStoredContactRecord(jid=lid_jid, last_updated_ms=2, phone_number=pn_jid)
    )
    merged = WaStoredContactRecord(
        jid=lid_jid,
        last_updated_ms=2,
        display_name="Alice",
        phone_number=pn_jid,
    )
    assert await store.contacts.get_by_jid(lid_jid) == merged
    assert await store.contacts.get_by_jid(pn_jid) == merged
    assert await store.contacts.get_by_phone_number(pn_jid) == merged
    assert await store.contacts.get_by_jid("nobody@s.whatsapp.net") is None
    assert await store.contacts.delete_by_jid(lid_jid) == 1
    assert await store.contacts.get_by_phone_number(pn_jid) is None
    assert await store.contacts.delete_by_jid(lid_jid) == 0
    await store.contacts.clear()


async def test_privacy_token_flow(store: StoreType) -> None:
    """Privacy tokens merge field-wise and support destroy."""
    first = WaStoredPrivacyTokenRecord(jid="a", updated_at_ms=1, tc_token=b"t")
    second = WaStoredPrivacyTokenRecord(jid="a", updated_at_ms=2, nct_salt=b"n")
    await store.privacy_token.upsert(first)
    await store.privacy_token.upsert_batch([second])
    assert await store.privacy_token.get_by_jid("a") == (
        WaStoredPrivacyTokenRecord(
            jid="a", updated_at_ms=2, tc_token=b"t", nct_salt=b"n"
        )
    )
    assert await store.privacy_token.get_by_jid("missing") is None
    assert await store.privacy_token.delete_by_jid("a") == 1
    assert await store.privacy_token.get_by_jid("a") is None
    await store.privacy_token.destroy()


async def test_retry_flow(store: StoreType) -> None:
    """Retry state, counters and expiry match the memory backend."""
    message = _RetryMessage(
        message_id="m1",
        eligible_requester_device_jids=["d1", "d2"],
        delivered_requester_device_jids=None,
        state="pending",
        updated_at_ms=100,
        expires_at_ms=10_000,
    )
    await store.retry.upsert_outbound_message(message)
    assert await store.retry.get_ttl_ms() == 60_000
    assert await store.retry.supports_raw_replay_payload() is True
    assert await store.retry.get_outbound_requester_status("m1", "d1") == (
        WaRetryRequesterStatus(eligible=True, delivered=False)
    )
    assert await store.retry.get_outbound_requester_status("m1", "dx") == (
        WaRetryRequesterStatus(eligible=False, delivered=False)
    )
    assert await store.retry.get_outbound_requester_status("nope", "d1") is None
    stored = await store.retry.get_outbound_message("m1")
    assert stored is not None
    assert stored.state == "pending"
    await store.retry.update_outbound_message_state("m1", "sent", 200, 20_000)
    refreshed = await store.retry.get_outbound_message("m1")
    assert refreshed is not None
    assert (refreshed.state, refreshed.expires_at_ms) == ("sent", 20_000)
    await store.retry.mark_outbound_requester_delivered("m1", "d1", 300, 30_000)
    assert await store.retry.get_outbound_requester_status("m1", "d1") == (
        WaRetryRequesterStatus(eligible=True, delivered=True)
    )
    assert await store.retry.increment_inbound_counter("m1", "d1", 400, 40_000) == 1
    assert await store.retry.increment_inbound_counter("m1", "d1", 500, 40_000) == 2
    assert await store.retry.cleanup_expired(25_000) == 0
    assert await store.retry.delete_outbound_message("m1") == 1
    assert await store.retry.get_outbound_message("m1") is None
    await store.retry.upsert_outbound_message(
        _RetryMessage(
            message_id="gone",
            eligible_requester_device_jids=["d1"],
            delivered_requester_device_jids=None,
            state="pending",
            updated_at_ms=100,
            expires_at_ms=500,
        )
    )
    assert await store.retry.increment_inbound_counter("gone", "d1", 100, 600) == 1
    assert await store.retry.cleanup_expired(1_000) == 2
    assert await store.retry.get_outbound_requester_status("gone", "d1") is None
    await store.retry.destroy()


async def test_group_metadata_expiry(store: StoreType) -> None:
    """Group metadata expires lazily and via explicit cleanup."""
    ttl_ms = 5 * 60 * 1000
    snapshot = WaGroupMetadataSnapshot(
        group_jid="g@g.us", participants=["a", "b"], updated_at_ms=1000
    )
    await store.group_metadata.upsert_group_metadata(snapshot)
    live = await store.group_metadata.get_group_metadata("g@g.us", now_ms=1000)
    assert live is not None
    assert list(live.participants) == ["a", "b"]
    assert (
        await store.group_metadata.get_group_metadata("g@g.us", now_ms=1000 + ttl_ms)
        is None
    )
    await store.group_metadata.upsert_group_metadata(snapshot)
    assert await store.group_metadata.cleanup_expired(1000 + ttl_ms) == 1
    assert await store.group_metadata.delete_group_metadata("g@g.us") == 0
    await store.group_metadata.upsert_group_metadata(snapshot)
    assert await store.group_metadata.delete_group_metadata("g@g.us") == 1
    await store.group_metadata.destroy()


async def test_chat_metadata_expiry(store: StoreType) -> None:
    """Chat metadata expires lazily and via explicit cleanup."""
    ttl_ms = 30 * 60 * 1000
    snapshot = WaChatMetadataSnapshot(
        chat_jid="c@s.whatsapp.net",
        updated_at_ms=2000,
        ephemeral_expiration=24,
        ephemeral_setting_timestamp=2000,
    )
    await store.chat_metadata.upsert_chat_metadata(snapshot)
    live_chat = await store.chat_metadata.get_chat_metadata(
        "c@s.whatsapp.net", now_ms=2000
    )
    assert live_chat is not None
    assert (
        live_chat.chat_jid,
        live_chat.updated_at_ms,
        live_chat.ephemeral_expiration,
        live_chat.ephemeral_setting_timestamp,
    ) == ("c@s.whatsapp.net", 2000, 24, 2000)
    assert (
        await store.chat_metadata.get_chat_metadata(
            "c@s.whatsapp.net", now_ms=2000 + ttl_ms
        )
        is None
    )
    await store.chat_metadata.upsert_chat_metadata(snapshot)
    assert await store.chat_metadata.cleanup_expired(2000 + ttl_ms) == 1
    await store.chat_metadata.upsert_chat_metadata(snapshot)
    assert await store.chat_metadata.delete_chat_metadata("c@s.whatsapp.net") == 1
    await store.chat_metadata.destroy()


async def test_device_list_flow(store: StoreType) -> None:
    """Device lists resolve both JID forms and expire together."""
    ttl_ms = 5 * 60 * 1000
    snapshot = WaDeviceListSnapshot(
        user_jid="u1",
        device_jids=["u1:1", "u1:2"],
        updated_at_ms=2000,
        alt_user_jid="lid1",
    )
    await store.device_list.upsert_user_devices_batch([snapshot])
    batch = await store.device_list.get_user_devices_batch(["u1", "u2"], now_ms=2000)
    assert batch[0] is not None
    assert list(batch[0].device_jids) == ["u1:1", "u1:2"]
    assert batch[1] is None
    assert await store.device_list.find_by_any_user_jid("lid1", now_ms=2000) == batch[0]
    assert await store.device_list.find_by_any_user_jid("nobody", now_ms=2000) is None
    assert await store.device_list.get_user_devices_batch(
        ["u1"], now_ms=2000 + ttl_ms
    ) == [None]
    assert (
        await store.device_list.find_by_any_user_jid("lid1", now_ms=2000 + ttl_ms)
        is None
    )
    await store.device_list.upsert_user_devices_batch([snapshot])
    assert await store.device_list.delete_user_devices("u1") == 1
    assert await store.device_list.find_by_any_user_jid("lid1", now_ms=2000) is None
    await store.device_list.destroy()


async def test_message_secret_flow(store: StoreType) -> None:
    """Message secrets expire from write time, lazily and via cleanup."""
    entry = WaMessageSecretEntry(secret=b"s3cr3t", sender_jid="news@newsletter")
    await store.message_secret.set("mid1", entry)
    assert await store.message_secret.get("mid1") == entry
    assert await store.message_secret.get_batch(["mid1", "missing"]) == [entry, None]
    await store.message_secret.set_batch(
        [WaMessageSecretEntryWithId(message_id="mid2", entry=entry)]
    )
    assert await store.message_secret.get("mid2") == entry
    assert await store.message_secret.get("mid1", now_ms=2**62) is None
    assert await store.message_secret.get("mid2") == entry
    assert await store.message_secret.cleanup_expired(2**62) == 1
    assert await store.message_secret.get("mid2") is None
    await store.message_secret.destroy()


def test_ttl_validation(tmp_path: Path) -> None:
    """Non-positive or non-finite TTLs are rejected at construction."""
    with pytest.raises(ValueError):
        SqliteStore(tmp_path / "a.sqlite", retry_ttl_ms=0)
    with pytest.raises(ValueError):
        SqliteStore(tmp_path / "b.sqlite", message_secret_ttl_ms=float("nan"))
    with pytest.raises(ValueError):
        JsonFileStore(tmp_path / "a.json", group_metadata_ttl_ms=-1)
    with pytest.raises(ValueError):
        JsonFileStore(tmp_path / "b.json", device_list_ttl_ms=True)


async def test_concurrency_smoke(store: StoreType) -> None:
    """Concurrent upserts/gets across domains stay consistent."""
    await asyncio.gather(
        *[store.threads.upsert(WaStoredThreadRecord(jid=f"t{i}")) for i in range(30)],
        *[
            store.messages.upsert(
                WaStoredMessageRecord(id=f"m{i}", thread_jid="t", from_me=True)
            )
            for i in range(30)
        ],
        *[
            store.contacts.upsert(WaStoredContactRecord(jid=f"c{i}", last_updated_ms=i))
            for i in range(30)
        ],
    )
    threads, messages = await asyncio.gather(
        store.threads.list(),
        store.messages.list_by_thread("t"),
    )
    assert len(threads) == 30
    assert len(messages) == 30
    assert await store.contacts.get_by_jid("c7") == (
        WaStoredContactRecord(jid="c7", last_updated_ms=7)
    )


async def test_persistence_reopen(kind: str, tmp_path: Path) -> None:
    """Durable backends reload state in a fresh instance; memory does not."""
    first = _make_store(kind, tmp_path)
    creds = _make_credentials()
    await first.auth.save(creds)
    await first.threads.upsert(WaStoredThreadRecord(jid="t", name="T"))
    await first.contacts.upsert(
        WaStoredContactRecord(jid="c", last_updated_ms=1, display_name="C")
    )
    await first.messages.upsert(
        WaStoredMessageRecord(id="m", thread_jid="t", from_me=True)
    )
    second = _reopen_store(kind, tmp_path)
    if second is None:
        assert await MemoryStore().auth.load() is None
        return
    assert await second.auth.load() == creds
    assert await second.threads.get_by_jid("t") == (
        WaStoredThreadRecord(jid="t", name="T")
    )
    assert await second.contacts.get_by_jid("c") == (
        WaStoredContactRecord(jid="c", last_updated_ms=1, display_name="C")
    )
    assert await second.messages.get_by_id("m") == (
        WaStoredMessageRecord(id="m", thread_jid="t", from_me=True)
    )


async def test_per_domain_override(tmp_path: Path) -> None:
    """A single domain can be swapped while the rest stays durable."""
    memory = MemoryStore()
    store = SqliteStore(tmp_path / "override.sqlite", messages=memory.messages)
    assert store.messages is memory.messages
    await store.messages.upsert(
        WaStoredMessageRecord(id="m", thread_jid="t", from_me=True)
    )
    assert await memory.messages.get_by_id("m") is not None
    json_store = JsonFileStore(tmp_path / "override.json", threads=memory.threads)
    assert json_store.threads is memory.threads


async def test_create_store_dropin(store: StoreType) -> None:
    """The public store drops into create_store as a single backend."""
    backend = store.to_backend()
    assert sorted(backend.stores.keys()) == sorted(STORE_BACKEND_DOMAINS)
    assert sorted(backend.caches.keys()) == sorted(CACHE_BACKEND_DOMAINS)
    ward = create_store(
        WaCreateStoreOptions(
            backends={"public": backend},
            providers={domain: "public" for domain in STORE_BACKEND_DOMAINS},
            cache_providers={domain: "public" for domain in CACHE_BACKEND_DOMAINS},
        )
    )
    bundle = ward.session("t1")
    creds = _make_credentials()
    await bundle.auth.save(creds)
    assert await bundle.auth.load() == creds
    await bundle.threads.upsert(WaStoredThreadRecord(jid="t"))
    assert await bundle.threads.get_by_jid("t") == WaStoredThreadRecord(jid="t")
    await bundle.retry.upsert_outbound_message(
        _RetryMessage(
            message_id="m",
            eligible_requester_device_jids=["d"],
            delivered_requester_device_jids=None,
            state="pending",
            updated_at_ms=1,
            expires_at_ms=10_000,
        )
    )
    assert await bundle.retry.get_outbound_requester_status("m", "d") == (
        WaRetryRequesterStatus(eligible=True, delivered=False)
    )
    await ward.destroy()


async def test_clear_all(store: StoreType) -> None:
    """``clear`` drops every domain at once."""
    await store.auth.save(_make_credentials())
    await store.threads.upsert(WaStoredThreadRecord(jid="t"))
    await store.messages.upsert(
        WaStoredMessageRecord(id="m", thread_jid="t", from_me=True)
    )
    await store.clear()
    assert await store.auth.load() is None
    assert await store.threads.list() == []
    assert await store.messages.get_by_id("m") is None


def test_codec_round_trip() -> None:
    """The JSON codec round-trips bytes, tuples, sets and dataclasses."""
    value: dict[str, Any] = {
        "plain": [True, None, 7, 1.5, "x"],
        "blob": b"\x00\x01\xff",
        "tuple": (1, "x"),
        "frozen": frozenset({1, 2}),
        "record": _FakeSession(blob=b"z"),
    }
    assert decode_jsonable(encode_jsonable(value)) == {
        "plain": [True, None, 7, 1.5, "x"],
        "blob": b"\x00\x01\xff",
        "tuple": (1, "x"),
        "frozen": {1, 2},
        "record": _FakeSession(blob=b"z"),
    }


def test_codec_rejects() -> None:
    """The JSON codec rejects non-JSON shapes loudly."""
    with pytest.raises(TypeError):
        encode_jsonable({1: "non-string-key"})
    with pytest.raises(TypeError):
        encode_jsonable(object())
    with pytest.raises(ValueError):
        encode_jsonable(float("nan"))
    with pytest.raises(TypeError):
        decode_jsonable({"$zapy.bytes": 123})
