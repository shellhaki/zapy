"""Port of ``src/signal/group/__tests__/sender-key.test.ts``."""

from __future__ import annotations

import pytest

from zapy._crypto.core.keys import prepend_version
from zapy._proto import WAProto_pb2
from zapy._signal.group import (
    SIGNAL_GROUP_VERSION,
    SenderKeyRecord,
    SignalAddress,
)
from zapy._signal.group.chain import derive_sender_key_msg_key, select_message_key
from zapy._signal.group.codec import (
    parse_distribution_payload,
    parse_sender_key_message,
)
from zapy._signal.group.manager import GroupSenderKeyCiphertext, SenderKeyManager
from zapy._store.memory.sender_key import SenderKeyMemoryStore
from zapy._util.bytes import concat_bytes

_SIGNAL_SIGNATURE_LENGTH = 64


def _make_bytes(length: int, seed: int = 0) -> bytes:
    return bytes((seed + index) & 0xFF for index in range(length))


def _make_address(user: str, device: int) -> SignalAddress:
    return SignalAddress(user=user, server="s.whatsapp.net", device=device)


def _make_sender_key_record(seed: int = 0) -> SenderKeyRecord:
    return SenderKeyRecord(
        group_id="120363000000000000@g.us",
        sender=_make_address("5511999999999", 0),
        key_id=10,
        iteration=0,
        chain_key=_make_bytes(32, seed),
        signing_public_key=prepend_version(_make_bytes(32, seed + 1), 0)[:33],
        signing_private_key=_make_bytes(32, seed + 2),
        unused_message_keys=(),
    )


class _CountingSenderKeyMemoryStore(SenderKeyMemoryStore):
    def __init__(self) -> None:
        super().__init__()
        self.distribution_writes = 0

    async def upsert_sender_key_distribution(self, record: object) -> None:
        self.distribution_writes += 1
        await super().upsert_sender_key_distribution(record)


def test_chain_derives_keys_and_handles_stale_future_counters() -> None:
    sender_key = _make_sender_key_record(11)

    derived = derive_sender_key_msg_key(0, sender_key.chain_key)
    assert len(derived.next_chain_key) == 32
    assert derived.message_key.iteration == 0
    assert len(derived.message_key.seed) == 50

    selected_future = select_message_key(sender_key, 3)
    assert selected_future.message_key.iteration == 3
    assert selected_future.updated_record.iteration == 4
    assert len(selected_future.updated_record.unused_message_keys or ()) > 0

    selected_stale = select_message_key(selected_future.updated_record, 1)
    assert selected_stale.message_key.iteration == 1
    assert len(selected_stale.updated_record.unused_message_keys or ()) < len(
        selected_future.updated_record.unused_message_keys or ()
    )

    with pytest.raises(ValueError, match="sender key message iteration is stale"):
        select_message_key(selected_stale.updated_record, 1)
    with pytest.raises(ValueError, match="sender key message is too far in future"):
        select_message_key(sender_key, 50_000)


def test_codec_parses_distribution_and_sender_key_messages() -> None:
    distribution_body = WAProto_pb2.SenderKeyDistributionMessage(
        id=7,
        iteration=2,
        chainKey=_make_bytes(32, 1),
        signingKey=_make_bytes(32, 2),
    ).SerializeToString()
    distribution_payload = prepend_version(distribution_body, SIGNAL_GROUP_VERSION)
    parsed_distribution = parse_distribution_payload(distribution_payload)
    assert parsed_distribution.key_id == 7
    assert parsed_distribution.iteration == 2
    assert len(parsed_distribution.chain_key) == 32
    assert len(parsed_distribution.signing_public_key) == 33

    sender_key_body = WAProto_pb2.SenderKeyMessage(
        id=7,
        iteration=5,
        ciphertext=_make_bytes(24, 9),
    ).SerializeToString()
    versioned = prepend_version(sender_key_body, SIGNAL_GROUP_VERSION)
    version_content_mac = concat_bytes(
        [versioned, _make_bytes(_SIGNAL_SIGNATURE_LENGTH, 10)]
    )
    parsed_message = parse_sender_key_message(version_content_mac)
    assert parsed_message.key_id == 7
    assert parsed_message.iteration == 5
    assert len(parsed_message.ciphertext) == 24

    invalid_body = WAProto_pb2.SenderKeyDistributionMessage(
        id=1,
        iteration=0,
        chainKey=_make_bytes(31, 1),
        signingKey=_make_bytes(32, 2),
    ).SerializeToString()
    with pytest.raises(ValueError, match="chainKey must be 32 bytes"):
        parse_distribution_payload(prepend_version(invalid_body, SIGNAL_GROUP_VERSION))


async def test_manager_distribution_encryption_decryption_and_errors() -> None:
    sender_store = SenderKeyMemoryStore()
    receiver_store = SenderKeyMemoryStore()
    sender_manager = SenderKeyManager(sender_store)
    receiver_manager = SenderKeyManager(receiver_store)
    group_id = "120363000000000000@g.us"
    sender = _make_address("5511888888888", 0)
    participants = [
        _make_address("5511000000001", 0),
        _make_address("5511000000002", 1),
    ]
    plaintext = _make_bytes(42, 5)

    prepared = await sender_manager.prepare_group_encryption(
        group_id, sender, plaintext
    )
    assert prepared.distribution_message.axolotl_sender_key_distribution_message

    before_mark = await sender_manager.filter_participants_needing_distribution(
        group_id, prepared.key_id, participants
    )
    assert len(before_mark) == 2

    await sender_manager.mark_sender_key_distributed(
        group_id, prepared.key_id, participants[:1]
    )
    after_mark = await sender_manager.filter_participants_needing_distribution(
        group_id, prepared.key_id, participants
    )
    assert after_mark == [participants[1]]

    await receiver_manager.process_sender_key_distribution_payload(
        group_id,
        sender,
        prepared.distribution_message.axolotl_sender_key_distribution_message,
    )

    decrypted = await receiver_manager.decrypt_group_message(prepared.ciphertext)
    assert decrypted == plaintext

    # Envelope-level key id override must still mismatch.
    bad_key_id = GroupSenderKeyCiphertext(
        group_id=prepared.ciphertext.group_id,
        sender=prepared.ciphertext.sender,
        ciphertext=prepared.ciphertext.ciphertext,
        key_id=prepared.key_id + 1,
        iteration=prepared.ciphertext.iteration,
    )
    with pytest.raises(ValueError, match="sender key id mismatch"):
        await receiver_manager.decrypt_group_message(bad_key_id)

    tampered = bytearray(prepared.ciphertext.ciphertext)
    tampered[-1] ^= 0x01
    tampered_envelope = GroupSenderKeyCiphertext(
        group_id=prepared.ciphertext.group_id,
        sender=prepared.ciphertext.sender,
        ciphertext=bytes(tampered),
    )
    with pytest.raises(ValueError, match="invalid sender key signature"):
        await receiver_manager.decrypt_group_message(tampered_envelope)


async def test_manager_does_not_record_distribution_for_sender_itself() -> None:
    store = _CountingSenderKeyMemoryStore()
    manager = SenderKeyManager(store)
    group_id = "120363000000000001@g.us"
    sender = _make_address("5511888888888", 1)
    plaintext = _make_bytes(24, 12)

    prepared = await manager.prepare_group_encryption(group_id, sender, plaintext)
    assert prepared.distribution_message.axolotl_sender_key_distribution_message
    assert store.distribution_writes == 0


async def test_manager_bypasses_signature_check_when_skipping() -> None:
    sender_store = SenderKeyMemoryStore()
    receiver_store = SenderKeyMemoryStore()
    sender_manager = SenderKeyManager(sender_store)
    receiver_strict = SenderKeyManager(receiver_store)
    receiver_skipping = SenderKeyManager(
        receiver_store, skip_signature_verification=True
    )
    group_id = "120363000000000000@g.us"
    sender = _make_address("5511777777777", 0)
    plaintext = _make_bytes(24, 7)

    prepared = await sender_manager.prepare_group_encryption(
        group_id, sender, plaintext
    )
    await receiver_strict.process_sender_key_distribution_payload(
        group_id,
        sender,
        prepared.distribution_message.axolotl_sender_key_distribution_message,
    )

    tampered = bytearray(prepared.ciphertext.ciphertext)
    tampered[-1] ^= 0x01
    tampered_envelope = GroupSenderKeyCiphertext(
        group_id=prepared.ciphertext.group_id,
        sender=prepared.ciphertext.sender,
        ciphertext=bytes(tampered),
    )

    with pytest.raises(ValueError, match="invalid sender key signature"):
        await receiver_strict.decrypt_group_message(tampered_envelope)

    decrypted = await receiver_skipping.decrypt_group_message(tampered_envelope)
    assert decrypted == plaintext
