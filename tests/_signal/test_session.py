"""Port of ``src/signal/session/__tests__/session.test.ts``."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Any

import pytest

from zapy._crypto.core.keys import prepend_version, to_serialized_pub_key
from zapy._crypto.curves.x25519 import X25519
from zapy._infra.log import create_noop_logger
from zapy._proto import WAProto_pb2
from zapy._signal.registration import (
    generate_pre_key_pair,
    generate_registration_info,
    generate_signed_pre_key,
)
from zapy._signal.session import (
    SIGNAL_MAC_SIZE,
    SIGNAL_VERSION,
    SignalAddress,
    SignalPreKeyBundleOneTimeKey,
    SignalPreKeyBundleSignedKey,
    SignalPeer,
    SignalPreKeyBundle,
    SignalRecvChain,
    SignalSendChain,
    SignalSerializedKeyPair,
    SignalSessionRecord,
    SignalSessionSnapshot,
)
from zapy._signal.session.encoding import encode_signal_session_snapshot
from zapy._signal.session.protocol import (
    DecryptEnvelope,
    EncryptRequest,
    PrefetchedSession,
    SignalProtocol,
    SignalProtocolStores,
)
from zapy._signal.session.ratchet import (
    decrypt_msg,
    derive_msg_key,
    select_message_key,
)
from zapy._signal.session.serializer import (
    deserialize_msg,
    deserialize_pk_msg,
    require_pre_key,
    require_signed_pre_key,
)
from zapy._store.memory.identity import WaIdentityMemoryStore
from zapy._store.memory.pre_key import WaPreKeyMemoryStore
from zapy._store.memory.session import WaSessionMemoryStore
from zapy._store.memory.signal import WaSignalMemoryStore
from zapy._util.bytes import concat_bytes


def _make_bytes(length: int, seed: int = 0) -> bytes:
    return bytes((seed + index) & 0xFF for index in range(length))


def _make_address(user: str) -> SignalAddress:
    return SignalAddress(user=user, device=0, server="s.whatsapp.net")


class _DelayFirstSetSessionStore(WaSessionMemoryStore):
    """Blocks the first ``set_session`` until released (mirrors the TS test)."""

    def __init__(self) -> None:
        super().__init__()
        self._block_first_set_session = True
        self._first_set_session_started = asyncio.Event()
        self._first_set_session_release = asyncio.Event()

    async def wait_first_set_session_started(self) -> None:
        await self._first_set_session_started.wait()

    def release_first_set_session(self) -> None:
        self._first_set_session_release.set()

    async def set_session(self, address: Any, session: Any) -> None:
        if self._block_first_set_session:
            self._block_first_set_session = False
            self._first_set_session_started.set()
            await self._first_set_session_release.wait()
        await super().set_session(address, session)


class _CountingGetSessionsBatchStore(WaSessionMemoryStore):
    def __init__(self) -> None:
        super().__init__()
        self.get_sessions_batch_calls = 0

    async def get_sessions_batch(self, addresses: Sequence[Any]) -> list[Any | None]:
        self.get_sessions_batch_calls += 1
        return await super().get_sessions_batch(addresses)


def _create_signal_msg_envelope(counter: int = 0) -> bytes:
    signal_body: bytes = WAProto_pb2.SignalMessage(
        ratchetKey=_make_bytes(32, 1),
        counter=counter,
        previousCounter=0,
        ciphertext=_make_bytes(16, 2),
    ).SerializeToString()
    versioned = prepend_version(signal_body, SIGNAL_VERSION)
    return concat_bytes([versioned, _make_bytes(SIGNAL_MAC_SIZE, 3)])


async def _make_protocol_pair() -> tuple[
    SignalProtocol,
    SignalProtocol,
    Any,
    Any,
    SignalPreKeyBundle,
    Any,
    WaPreKeyMemoryStore,
]:
    alice_store = WaSignalMemoryStore()
    alice_pre_key_store = WaPreKeyMemoryStore()
    alice_session_store = WaSessionMemoryStore()
    alice_identity_store = WaIdentityMemoryStore()
    bob_store = WaSignalMemoryStore()
    bob_pre_key_store = WaPreKeyMemoryStore()
    bob_session_store = WaSessionMemoryStore()
    bob_identity_store = WaIdentityMemoryStore()

    alice_registration = generate_registration_info()
    bob_registration = generate_registration_info()
    await alice_store.set_registration_info(alice_registration)
    await bob_store.set_registration_info(bob_registration)

    bob_signed_pre_key = generate_signed_pre_key(
        1, bob_registration.identity_key_pair.priv_key
    )
    bob_one_time_pre_key = generate_pre_key_pair(9)
    await bob_store.set_signed_pre_key(bob_signed_pre_key)
    await bob_pre_key_store.put_pre_key(bob_one_time_pre_key)

    logger = create_noop_logger()
    alice_protocol = SignalProtocol(
        SignalProtocolStores(
            signal=alice_store,
            pre_key=alice_pre_key_store,
            session=alice_session_store,
            identity=alice_identity_store,
        ),
        logger,
    )
    bob_protocol = SignalProtocol(
        SignalProtocolStores(
            signal=bob_store,
            pre_key=bob_pre_key_store,
            session=bob_session_store,
            identity=bob_identity_store,
        ),
        logger,
    )
    bundle = SignalPreKeyBundle(
        reg_id=bob_registration.registration_id,
        identity=bob_registration.identity_key_pair.pub_key,
        signed_key=SignalPreKeyBundleSignedKey(
            id=bob_signed_pre_key.key_id,
            public_key=bob_signed_pre_key.key_pair.pub_key,
            signature=bob_signed_pre_key.signature,
        ),
        one_time_key=SignalPreKeyBundleOneTimeKey(
            id=bob_one_time_pre_key.key_id,
            public_key=bob_one_time_pre_key.key_pair.pub_key,
        ),
    )
    return (
        alice_protocol,
        bob_protocol,
        alice_registration,
        bob_registration,
        bundle,
        bob_one_time_pre_key,
        bob_pre_key_store,
    )


def test_serializer_parses_signal_and_prekey_envelopes() -> None:
    msg_envelope = _create_signal_msg_envelope(7)
    parsed = deserialize_msg(msg_envelope)
    assert parsed.counter == 7
    assert len(parsed.ratchet_pub_key) == 33
    assert len(parsed.ciphertext) == 16

    pre_key_body: bytes = WAProto_pb2.PreKeySignalMessage(
        registrationId=123,
        preKeyId=5,
        signedPreKeyId=6,
        baseKey=_make_bytes(32, 20),
        identityKey=_make_bytes(32, 21),
        message=msg_envelope,
    ).SerializeToString()
    pre_key_envelope = prepend_version(pre_key_body, SIGNAL_VERSION)
    parsed_pre_key = deserialize_pk_msg(pre_key_envelope)
    assert parsed_pre_key.remote.reg_id == 123
    assert parsed_pre_key.local_signed_pre_key_id == 6
    assert parsed_pre_key.local_one_time_key_id == 5
    assert len(parsed_pre_key.session_base_key) == 33


async def test_serializer_key_loaders_require_store_prekeys() -> None:
    store = WaSignalMemoryStore()
    pre_key_store = WaPreKeyMemoryStore()
    registration = generate_registration_info()
    await store.set_registration_info(registration)

    signed = generate_signed_pre_key(10, registration.identity_key_pair.priv_key)
    one_time = generate_pre_key_pair(77)
    await store.set_signed_pre_key(signed)
    await pre_key_store.put_pre_key(one_time)

    loaded_signed = await require_signed_pre_key(store, 10)
    loaded_pre_key = await require_pre_key(pre_key_store, 77)
    assert loaded_signed.key_id == 10
    assert loaded_pre_key.key_id == 77

    with pytest.raises(ValueError, match="signed prekey 11 not found"):
        await require_signed_pre_key(store, 11)
    with pytest.raises(ValueError, match="prekey 78 not found"):
        await require_pre_key(pre_key_store, 78)


def test_ratchet_derives_selects_and_rejects_duplicates() -> None:
    chain_key = _make_bytes(32, 40)
    derived = derive_msg_key(0, chain_key)
    assert len(derived.next_chain_key) == 32
    assert len(derived.message_key.cipher_key) == 32
    assert len(derived.message_key.mac_key) == 32
    assert len(derived.message_key.iv) == 16

    chain = SignalRecvChain(
        ratchet_pub_key=_make_bytes(33, 70),
        next_msg_index=0,
        chain_key=chain_key,
        unused_msg_keys=(),
    )
    future = select_message_key(chain, 2)
    assert future.message_key.index == 2
    assert future.updated_chain.next_msg_index == 3
    assert len(future.updated_chain.unused_msg_keys) > 0

    stale = select_message_key(future.updated_chain, 1)
    assert stale.message_key.index == 1
    with pytest.raises(ValueError, match="duplicate message"):
        select_message_key(stale.updated_chain, 1)
    with pytest.raises(ValueError, match="message too far in future"):
        select_message_key(chain, 5_000)


async def test_protocol_establishes_outgoing_session_and_decrypts() -> None:
    (
        alice_protocol,
        bob_protocol,
        _alice_registration,
        bob_registration,
        bundle,
        bob_one_time_pre_key,
        bob_pre_key_store,
    ) = await _make_protocol_pair()
    alice_address = _make_address("5511000000001")
    bob_address = _make_address("5511000000002")

    await alice_protocol.establish_outgoing_session(bob_address, bundle)

    plaintext = _make_bytes(25, 5)
    encrypted = await alice_protocol.encrypt_message(
        bob_address, plaintext, bob_registration.identity_key_pair.pub_key
    )
    assert encrypted.type == "pkmsg"
    assert encrypted.base_key is not None

    decrypted = await bob_protocol.decrypt_message(
        alice_address,
        DecryptEnvelope(type=encrypted.type, ciphertext=encrypted.ciphertext),
    )
    assert decrypted == plaintext
    remaining = await bob_pre_key_store.get_pre_key_by_id(bob_one_time_pre_key.key_id)
    assert remaining is None

    with pytest.raises(ValueError, match="identity mismatch"):
        await alice_protocol.encrypt_message(
            bob_address, plaintext, _make_bytes(32, 99)
        )


async def test_protocol_throws_decrypting_msg_without_session() -> None:
    store = WaSignalMemoryStore()
    registration = generate_registration_info()
    await store.set_registration_info(registration)

    protocol = SignalProtocol(
        SignalProtocolStores(
            signal=store,
            pre_key=WaPreKeyMemoryStore(),
            session=WaSessionMemoryStore(),
            identity=WaIdentityMemoryStore(),
        ),
        create_noop_logger(),
    )
    with pytest.raises(ValueError, match="signal session not found"):
        await protocol.decrypt_message(
            _make_address("5511000000009"),
            DecryptEnvelope(type="msg", ciphertext=_create_signal_msg_envelope(1)),
        )


async def test_protocol_serializes_decrypt_updates_for_same_address() -> None:
    alice_store = WaSignalMemoryStore()
    alice_pre_key_store = WaPreKeyMemoryStore()
    alice_session_store = WaSessionMemoryStore()
    alice_identity_store = WaIdentityMemoryStore()
    bob_store = WaSignalMemoryStore()
    bob_pre_key_store = WaPreKeyMemoryStore()
    bob_session_store = _DelayFirstSetSessionStore()
    bob_identity_store = WaIdentityMemoryStore()

    alice_registration = generate_registration_info()
    bob_registration = generate_registration_info()
    await alice_store.set_registration_info(alice_registration)
    await bob_store.set_registration_info(bob_registration)

    bob_signed_pre_key = generate_signed_pre_key(
        1, bob_registration.identity_key_pair.priv_key
    )
    bob_one_time_pre_key = generate_pre_key_pair(9)
    await bob_store.set_signed_pre_key(bob_signed_pre_key)
    await bob_pre_key_store.put_pre_key(bob_one_time_pre_key)

    logger = create_noop_logger()
    alice_protocol = SignalProtocol(
        SignalProtocolStores(
            signal=alice_store,
            pre_key=alice_pre_key_store,
            session=alice_session_store,
            identity=alice_identity_store,
        ),
        logger,
    )
    bob_protocol = SignalProtocol(
        SignalProtocolStores(
            signal=bob_store,
            pre_key=bob_pre_key_store,
            session=bob_session_store,
            identity=bob_identity_store,
        ),
        logger,
    )
    alice_address = _make_address("5511000000011")
    bob_address = _make_address("5511000000022")

    bundle = SignalPreKeyBundle(
        reg_id=bob_registration.registration_id,
        identity=bob_registration.identity_key_pair.pub_key,
        signed_key=SignalPreKeyBundleSignedKey(
            id=bob_signed_pre_key.key_id,
            public_key=bob_signed_pre_key.key_pair.pub_key,
            signature=bob_signed_pre_key.signature,
        ),
        one_time_key=SignalPreKeyBundleOneTimeKey(
            id=bob_one_time_pre_key.key_id,
            public_key=bob_one_time_pre_key.key_pair.pub_key,
        ),
    )
    await alice_protocol.establish_outgoing_session(bob_address, bundle)

    first_plaintext = _make_bytes(24, 31)
    second_plaintext = _make_bytes(24, 63)
    first_encrypted = await alice_protocol.encrypt_message(
        bob_address, first_plaintext, bob_registration.identity_key_pair.pub_key
    )
    second_encrypted = await alice_protocol.encrypt_message(
        bob_address, second_plaintext, bob_registration.identity_key_pair.pub_key
    )
    assert first_encrypted.type == "pkmsg"

    # Python bodies run only when awaited, so schedule the first decrypt as a
    # task (mirrors the TS eager async-body start) before waiting for it.
    first_decrypt = asyncio.ensure_future(
        bob_protocol.decrypt_message(
            alice_address,
            DecryptEnvelope(
                type=first_encrypted.type, ciphertext=first_encrypted.ciphertext
            ),
        )
    )
    await bob_session_store.wait_first_set_session_started()

    second_decrypt = asyncio.ensure_future(
        bob_protocol.decrypt_message(
            alice_address,
            DecryptEnvelope(
                type=second_encrypted.type, ciphertext=second_encrypted.ciphertext
            ),
        )
    )

    bob_session_store.release_first_set_session()
    decrypted_first, decrypted_second = await asyncio.gather(
        first_decrypt, second_decrypt
    )
    assert decrypted_first == first_plaintext
    assert decrypted_second == second_plaintext


async def test_protocol_reloads_sessions_even_with_prefetch() -> None:
    alice_store = WaSignalMemoryStore()
    alice_pre_key_store = WaPreKeyMemoryStore()
    alice_session_store = _CountingGetSessionsBatchStore()
    alice_identity_store = WaIdentityMemoryStore()
    bob_store = WaSignalMemoryStore()
    bob_pre_key_store = WaPreKeyMemoryStore()

    alice_registration = generate_registration_info()
    bob_registration = generate_registration_info()
    await alice_store.set_registration_info(alice_registration)
    await bob_store.set_registration_info(bob_registration)

    bob_signed_pre_key = generate_signed_pre_key(
        1, bob_registration.identity_key_pair.priv_key
    )
    bob_one_time_pre_key = generate_pre_key_pair(9)
    await bob_store.set_signed_pre_key(bob_signed_pre_key)
    await bob_pre_key_store.put_pre_key(bob_one_time_pre_key)

    alice_protocol = SignalProtocol(
        SignalProtocolStores(
            signal=alice_store,
            pre_key=alice_pre_key_store,
            session=alice_session_store,
            identity=alice_identity_store,
        ),
        create_noop_logger(),
    )
    bob_address = _make_address("5511000000055")

    bundle = SignalPreKeyBundle(
        reg_id=bob_registration.registration_id,
        identity=bob_registration.identity_key_pair.pub_key,
        signed_key=SignalPreKeyBundleSignedKey(
            id=bob_signed_pre_key.key_id,
            public_key=bob_signed_pre_key.key_pair.pub_key,
            signature=bob_signed_pre_key.signature,
        ),
        one_time_key=SignalPreKeyBundleOneTimeKey(
            id=bob_one_time_pre_key.key_id,
            public_key=bob_one_time_pre_key.key_pair.pub_key,
        ),
    )
    await alice_protocol.establish_outgoing_session(bob_address, bundle)

    prefetched = await alice_session_store.get_session(bob_address)
    assert prefetched is not None

    plaintext = _make_bytes(18, 91)
    await alice_protocol.encrypt_messages_batch(
        [EncryptRequest(address=bob_address, plaintext=plaintext)],
        [PrefetchedSession(address=bob_address, session=prefetched)],
    )

    assert alice_session_store.get_sessions_batch_calls > 0


def _make_session_snapshot(seed: int) -> SignalSessionSnapshot:
    pair = X25519.generate_key_pair()
    return SignalSessionSnapshot(
        local=SignalPeer(reg_id=1, pub_key=_make_bytes(33, seed)),
        remote=SignalPeer(reg_id=2, pub_key=_make_bytes(33, seed + 1)),
        root_key=_make_bytes(32, seed + 2),
        send_chain=SignalSendChain(
            ratchet_key=SignalSerializedKeyPair(
                pub_key=to_serialized_pub_key(pair.pub_key),
                priv_key=bytes(pair.priv_key),
            ),
            next_msg_index=0,
            chain_key=_make_bytes(32, seed + 5),
        ),
        recv_chains=(),
        initial_exchange_info=None,
        prev_send_chain_highest_index=0,
        alice_base_key=_make_bytes(33, seed + 6),
    )


def test_decrypt_msg_skips_undecodable_prev_and_rethrows() -> None:
    snapshot = _make_session_snapshot(200)
    valid_prev = encode_signal_session_snapshot(snapshot)
    corrupt_prev: Any = WAProto_pb2.SessionStructure()
    corrupt_prev.localIdentityPublic = _make_bytes(33, 300)
    corrupt_prev.remoteIdentityPublic = _make_bytes(33, 301)
    corrupt_prev.localRegistrationId = 1
    corrupt_prev.remoteRegistrationId = 2
    corrupt_prev.rootKey = _make_bytes(32, 302)
    corrupt_prev.aliceBaseKey = _make_bytes(33, 306)
    base = _make_session_snapshot(100)
    session = SignalSessionRecord(
        local=base.local,
        remote=base.remote,
        root_key=base.root_key,
        send_chain=SignalSendChain(
            ratchet_key=SignalSerializedKeyPair(
                pub_key=_make_bytes(33, 103), priv_key=_make_bytes(32, 104)
            ),
            next_msg_index=0,
            chain_key=_make_bytes(32, 105),
        ),
        recv_chains=(),
        initial_exchange_info=None,
        prev_send_chain_highest_index=0,
        alice_base_key=base.alice_base_key,
        prev_sessions=(corrupt_prev, valid_prev),
    )

    parsed = deserialize_msg(_create_signal_msg_envelope())
    reported: list[tuple[int, str]] = []

    def _on_error(error: Exception, index: int) -> None:
        reported.append((index, str(error)))

    with pytest.raises(ValueError, match="invalid message mac"):
        decrypt_msg(session, parsed, _on_error)

    assert [index for index, _ in reported] == [0, 1]
    assert "missing prevSessions[0].senderChain" in reported[0][1]
    assert "invalid message mac" in reported[1][1]
