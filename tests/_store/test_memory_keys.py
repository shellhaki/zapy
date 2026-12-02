"""Port of ``src/store/memory/__tests__/memory-providers.test.ts``.

Only the sections covering session, sender-key, identity, privacy-token and
message-secret live here; auth/signal/pre-key keep their existing tests and
the appstate/message/thread/retry/device-list sections belong to sibling
workers.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import time

import pytest

from zapy._store.contracts.message_secret import (
    WaMessageSecretEntry,
    WaMessageSecretEntryWithId,
)
from zapy._store.contracts.privacy_token import WaStoredPrivacyTokenRecord
from zapy._store.memory.identity import WaIdentityMemoryStore
from zapy._store.memory.message_secret import WaMessageSecretMemoryStore
from zapy._store.memory.privacy_token import WaPrivacyTokenMemoryStore
from zapy._store.memory.sender_key import SenderKeyMemoryStore
from zapy._store.memory.session import WaSessionMemoryStore, signal_address_key


@dataclass(frozen=True, slots=True)
class _Address:
    user: str
    device: int = 0
    server: str | None = None


@dataclass(frozen=True, slots=True)
class _SessionEntry:
    address: _Address
    session: Any


@dataclass(frozen=True, slots=True)
class _IdentityEntry:
    address: _Address
    identity_key: bytes


@dataclass(frozen=True, slots=True)
class _SenderKeyRecord:
    group_id: str
    sender: _Address
    key_id: int
    iteration: int
    chain_key: bytes
    signing_public_key: bytes


@dataclass(frozen=True, slots=True)
class _SenderKeyDistributionRecord:
    group_id: str
    sender: _Address
    key_id: int
    timestamp_ms: int


def _key(user: str) -> str:
    return signal_address_key(_Address(user=user, device=0))


_POSITIVE_INT_MESSAGE = (
    r"WaPrivacyTokenMemoryStore\.maxEntries must be a positive safe integer"
)


async def test_session_store_set_get_and_batch() -> None:
    store = WaSessionMemoryStore()
    address_a = _Address(user="5511", server="s.whatsapp.net", device=0)
    address_b = _Address(user="5522", server="s.whatsapp.net", device=0)
    session_a = {
        "local": {"reg_id": 1},
        "remote": {"reg_id": 2},
        "root_key": bytes(32),
    }
    await store.set_session(address_a, session_a)
    assert await store.get_sessions_batch([]) == []
    assert await store.get_sessions_batch([address_a, address_b]) == [session_a, None]
    session_b = {**session_a, "remote": {"reg_id": 3}}
    await store.set_sessions_batch(
        [_SessionEntry(address=address_b, session=session_b)]
    )
    assert await store.get_sessions_batch([address_a, address_b]) == [
        session_a,
        session_b,
    ]
    assert await store.has_session(address_a) is True
    assert await store.has_session(address_b) is True
    await store.delete_session(address_a)
    assert await store.get_session(address_a) is None
    assert await store.get_session(address_b) == session_b


async def test_identity_store_batch_round_trip() -> None:
    store = WaIdentityMemoryStore()
    address_a = _Address(user="5511", server="s.whatsapp.net", device=0)
    address_b = _Address(user="5522", server="s.whatsapp.net", device=0)
    await store.set_remote_identity(address_a, bytes([7]))
    assert await store.get_remote_identities([]) == []
    assert await store.get_remote_identities([address_a, address_b, address_a]) == [
        bytes([7]),
        None,
        bytes([7]),
    ]
    await store.set_remote_identities(
        [_IdentityEntry(address=address_b, identity_key=bytes([9]))]
    )
    assert await store.get_remote_identity(address_b) == bytes([9])


async def test_sender_key_store_upsert_get_and_group_list() -> None:
    store = SenderKeyMemoryStore(max_sender_keys=10, max_sender_distributions=10)
    sender = _Address(user="u", server="s.whatsapp.net", device=1)
    await store.upsert_sender_key(
        _SenderKeyRecord(
            group_id="g1",
            sender=sender,
            key_id=1,
            iteration=0,
            chain_key=bytes(32),
            signing_public_key=bytes(33),
        )
    )
    record = await store.get_device_sender_key("g1", sender)
    assert record is not None
    await store.upsert_sender_key_distribution(
        _SenderKeyDistributionRecord(
            group_id="g1", sender=sender, key_id=1, timestamp_ms=1
        )
    )
    distributions = await store.get_device_sender_key_distributions("g1", [sender])
    assert len(distributions) == 1
    assert distributions[0] is not None
    grouped = await store.get_group_sender_key_list("g1")
    assert len(grouped.sk_list) == 1
    assert len(grouped.sk_distrib_list) == 1
    empty = await store.get_group_sender_key_list("other")
    assert empty.sk_list == []
    assert empty.sk_distrib_list == []


async def test_message_secret_store_covers_set_get_batch_ttl_and_cleanup() -> None:
    store = WaMessageSecretMemoryStore(100, max_secrets=2)

    entry_a = WaMessageSecretEntry(
        secret=bytes([1, 2, 3]), sender_jid="alice@s.whatsapp.net"
    )
    entry_b = WaMessageSecretEntry(
        secret=bytes([4, 5, 6]), sender_jid="bob@s.whatsapp.net"
    )
    entry_c = WaMessageSecretEntry(
        secret=bytes([7, 8, 9]), sender_jid="carol@s.whatsapp.net"
    )

    await store.set("msg-1", entry_a)
    await store.set("msg-2", entry_b)
    assert await store.get("msg-1") == entry_a
    assert await store.get("msg-2") == entry_b
    assert await store.get("missing") is None

    # Bounds eviction: max_secrets=2, so msg-1 gets evicted.
    await store.set("msg-3", entry_c)
    assert await store.get("msg-1") is None
    assert await store.get("msg-3") == entry_c

    # get_batch preserves order and handles missing entries.
    assert await store.get_batch(["msg-3", "missing", "msg-2"]) == [
        entry_c,
        None,
        entry_b,
    ]

    # Empty get_batch.
    assert await store.get_batch([]) == []

    # set_batch.
    await store.clear()
    await store.set_batch(
        [
            WaMessageSecretEntryWithId(message_id="b-1", entry=entry_a),
            WaMessageSecretEntryWithId(message_id="b-2", entry=entry_b),
        ]
    )
    assert await store.get("b-1") == entry_a
    assert await store.get("b-2") == entry_b

    # TTL expiry on get (entries live 100ms; travel past it).
    now_ms = time.time() * 1000.0
    assert await store.get("b-1", now_ms + 200) is None

    # TTL expiry on get_batch.
    assert await store.get_batch(["b-2"], now_ms + 200) == [None]

    # cleanup_expired.
    await store.clear()
    await store.set("c-1", entry_a)
    await store.set("c-2", entry_b)
    removed = await store.cleanup_expired(time.time() * 1000.0 + 200)
    assert removed == 2
    assert await store.get("c-1") is None

    # Clear.
    await store.set("d-1", entry_a)
    await store.clear()
    assert await store.get("d-1") is None

    await store.destroy()


async def test_privacy_token_store_merges_partial_updates_and_evicts() -> None:
    store = WaPrivacyTokenMemoryStore(1)

    await store.upsert(
        WaStoredPrivacyTokenRecord(
            jid="a@s.whatsapp.net",
            tc_token=bytes([1, 2, 3]),
            tc_token_timestamp=11,
            updated_at_ms=1,
        )
    )
    await store.upsert(
        WaStoredPrivacyTokenRecord(
            jid="a@s.whatsapp.net",
            tc_token_sender_timestamp=22,
            updated_at_ms=2,
        )
    )

    merged = await store.get_by_jid("a@s.whatsapp.net")
    assert merged is not None
    assert merged.tc_token == bytes([1, 2, 3])
    assert merged.tc_token_timestamp == 11
    assert merged.tc_token_sender_timestamp == 22

    await store.upsert(
        WaStoredPrivacyTokenRecord(
            jid="b@s.whatsapp.net", nct_salt=bytes([9, 9]), updated_at_ms=3
        )
    )

    assert await store.get_by_jid("a@s.whatsapp.net") is None
    assert await store.get_by_jid("b@s.whatsapp.net") is not None
    assert await store.delete_by_jid("b@s.whatsapp.net") == 1
    assert await store.delete_by_jid("missing@s.whatsapp.net") == 0
    await store.destroy()


async def test_privacy_token_store_rejects_bad_max_entries() -> None:
    for max_entries in (0, -1, 1.5, float("nan")):
        with pytest.raises(ValueError, match=_POSITIVE_INT_MESSAGE):
            WaPrivacyTokenMemoryStore(max_entries)


async def test_signal_stores_take_no_ttl_and_have_no_destroy() -> None:
    # The TS original passes `{ ttlMs }` with @ts-expect-error and asserts no
    # `setInterval` fires: none of these stores own a timer. Expiry is lazy
    # (message-secret only); entries never vanish on their own.
    session = WaSessionMemoryStore()
    identity = WaIdentityMemoryStore()
    sender_key = SenderKeyMemoryStore()
    privacy_token = WaPrivacyTokenMemoryStore(10)
    assert not hasattr(session, "destroy")
    assert not hasattr(identity, "destroy")
    assert not hasattr(sender_key, "destroy")
    with pytest.raises(TypeError):
        WaSessionMemoryStore(ttl_ms=1000)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        WaIdentityMemoryStore(ttl_ms=1000)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        SenderKeyMemoryStore(ttl_ms=1000)  # type: ignore[call-arg]

    address = _Address(user="a", device=0)
    await session.set_session(address, {"marker": 1})
    await identity.set_remote_identity(address, bytes([1]))
    await sender_key.upsert_sender_key(
        _SenderKeyRecord(
            group_id="g",
            sender=address,
            key_id=1,
            iteration=0,
            chain_key=bytes([1]),
            signing_public_key=bytes([2]),
        )
    )
    await privacy_token.upsert(WaStoredPrivacyTokenRecord(jid="a", updated_at_ms=1))

    assert await session.get_session(address) == {"marker": 1}
    assert await identity.get_remote_identity(address) == bytes([1])
    assert await sender_key.get_device_sender_key("g", address) is not None
    assert await privacy_token.get_by_jid("a") is not None


async def test_signal_stores_report_hits_writes_removals_and_clears_to_hooks() -> None:
    class _Session(WaSessionMemoryStore):
        def __init__(self, max_sessions: int | float | None = None) -> None:
            super().__init__(max_sessions=max_sessions)
            self.events: list[str] = []

        def on_entry_access(self, key: str) -> None:
            self.events.append(f"access {key}")

        def on_entry_remove(self, key: str) -> None:
            self.events.append(f"remove {key}")

        def on_entries_clear(self) -> None:
            self.events.append("clear")

    class _Identity(WaIdentityMemoryStore):
        def __init__(self, max_remote_identities: int | float | None = None) -> None:
            super().__init__(max_remote_identities=max_remote_identities)
            self.events: list[str] = []

        def on_entry_access(self, key: str) -> None:
            self.events.append(f"access {key}")

        def on_entry_remove(self, key: str) -> None:
            self.events.append(f"remove {key}")

        def on_entries_clear(self) -> None:
            self.events.append("clear")

    class _SenderKey(SenderKeyMemoryStore):
        def __init__(self) -> None:
            super().__init__(max_sender_keys=1, max_sender_distributions=1)
            self.events: list[str] = []

        def on_entry_access(self, entries: dict[str, Any], key: str) -> None:
            kind = "key" if entries is self._sender_keys else "dist"
            self.events.append(f"{kind} access {key}")

        def on_entry_remove(self, entries: dict[str, Any], key: str) -> None:
            kind = "key" if entries is self._sender_keys else "dist"
            self.events.append(f"{kind} remove {key}")

        def on_entries_clear(self) -> None:
            self.events.append("clear")

    class _PrivacyToken(WaPrivacyTokenMemoryStore):
        def __init__(self, max_entries: int | float | None = None) -> None:
            super().__init__(max_entries=max_entries)
            self.events: list[str] = []

        def on_entry_access(self, jid: str) -> None:
            self.events.append(f"access {jid}")

        def on_entry_remove(self, jid: str) -> None:
            self.events.append(f"remove {jid}")

        def on_entries_clear(self) -> None:
            self.events.append("clear")

    session = _Session(max_sessions=2)
    await session.set_session(_Address(user="a"), {"marker": 1})
    await session.set_sessions_batch(
        [_SessionEntry(address=_Address(user="b"), session={"marker": 2})]
    )
    await session.get_session(_Address(user="a"))
    await session.get_session(_Address(user="x"))
    await session.get_sessions_batch([_Address(user="b"), _Address(user="x")])
    await session.has_session(_Address(user="a"))
    await session.has_sessions([_Address(user="x"), _Address(user="b")])
    await session.set_session(_Address(user="c"), {"marker": 3})
    await session.delete_session(_Address(user="b"))
    await session.delete_session(_Address(user="x"))
    await session.clear()
    assert session.events == [
        f"access {_key('a')}",
        f"access {_key('b')}",
        f"access {_key('a')}",
        f"access {_key('b')}",
        f"access {_key('a')}",
        f"access {_key('b')}",
        f"remove {_key('a')}",
        f"access {_key('c')}",
        f"remove {_key('b')}",
        "clear",
    ]

    identity = _Identity(max_remote_identities=1)
    await identity.set_remote_identity(_Address(user="a"), bytes([1]))
    await identity.get_remote_identities([_Address(user="a"), _Address(user="x")])
    await identity.set_remote_identities(
        [_IdentityEntry(address=_Address(user="b"), identity_key=bytes([2]))]
    )
    await identity.get_remote_identity(_Address(user="b"))
    await identity.clear()
    assert identity.events == [
        f"access {_key('a')}",
        f"access {_key('a')}",
        f"remove {_key('a')}",
        f"access {_key('b')}",
        f"access {_key('b')}",
        "clear",
    ]

    sender_key = _SenderKey()
    await sender_key.upsert_sender_key(
        _SenderKeyRecord(
            group_id="g",
            sender=_Address(user="a"),
            key_id=1,
            iteration=0,
            chain_key=bytes([1]),
            signing_public_key=bytes([2]),
        )
    )
    await sender_key.upsert_sender_key_distributions(
        [
            _SenderKeyDistributionRecord(
                group_id="g", sender=_Address(user="a"), key_id=1, timestamp_ms=1
            )
        ]
    )
    await sender_key.get_device_sender_key("g", _Address(user="a"))
    await sender_key.get_device_sender_key_distributions(
        "g", [_Address(user="a"), _Address(user="x")]
    )
    await sender_key.get_group_sender_key_list("g")
    await sender_key.upsert_sender_key(
        _SenderKeyRecord(
            group_id="g",
            sender=_Address(user="b"),
            key_id=1,
            iteration=0,
            chain_key=bytes([1]),
            signing_public_key=bytes([2]),
        )
    )
    await sender_key.mark_forget_sender_key("g", [_Address(user="b")])
    await sender_key.delete_device_sender_key(_Address(user="a"))
    await sender_key.clear()
    assert sender_key.events == [
        f"key access g|{_key('a')}",
        f"dist access g|{_key('a')}",
        f"key access g|{_key('a')}",
        f"dist access g|{_key('a')}",
        f"key remove g|{_key('a')}",
        f"key access g|{_key('b')}",
        f"key remove g|{_key('b')}",
        f"dist remove g|{_key('a')}",
        "clear",
    ]

    privacy_token = _PrivacyToken(max_entries=1)
    await privacy_token.upsert(WaStoredPrivacyTokenRecord(jid="a", updated_at_ms=1))
    await privacy_token.get_by_jid("a")
    await privacy_token.get_by_jid("x")
    await privacy_token.upsert_batch(
        [WaStoredPrivacyTokenRecord(jid="b", updated_at_ms=2)]
    )
    await privacy_token.delete_by_jid("b")
    await privacy_token.delete_by_jid("x")
    await privacy_token.destroy()
    assert privacy_token.events == [
        "access a",
        "access a",
        "remove a",
        "access b",
        "remove b",
        "clear",
    ]
