"""Sender-key group encryption (mirrors ``src/signal/group/SenderKeyManager.ts``)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, replace
from typing import Any

from zapy._crypto.core.keys import (
    prepend_version,
    to_raw_pub_key,
    to_serialized_pub_key,
)
from zapy._crypto.core.primitives import aes_cbc_decrypt, aes_cbc_encrypt
from zapy._crypto.core.random import random_bytes, random_int
from zapy._crypto.core.xeddsa import xeddsa_sign, xeddsa_verify
from zapy._crypto.curves.x25519 import X25519
from zapy._proto import WAProto_pb2
from zapy._protocol.defaults import HOST_DOMAIN
from zapy._signal.group import (
    SIGNAL_GROUP_VERSION,
    SenderKeyDistributionRecord,
    SenderKeyRecord,
    SignalAddress,
)
from zapy._signal.group.chain import derive_sender_key_msg_key, select_message_key
from zapy._signal.group.codec import (
    parse_distribution_payload,
    parse_sender_key_message,
)
from zapy._store.contracts.sender_key import WaSenderKeyStore
from zapy._util.bytes import concat_bytes

_SIGNAL_SIGNATURE_LENGTH = 64


@dataclass(frozen=True, slots=True)
class GroupSenderKeyDistributionMessage:
    """Versioned distribution payload for one sender key."""

    group_id: str
    axolotl_sender_key_distribution_message: bytes


@dataclass(frozen=True, slots=True)
class GroupSenderKeyCiphertext:
    """Wire envelope of one sender-key group message."""

    group_id: str
    sender: SignalAddress
    ciphertext: bytes
    key_id: int | None = None
    iteration: int | None = None


@dataclass(frozen=True, slots=True)
class PreparedGroupEncryption:
    """Distribution message plus ciphertext for one group plaintext."""

    distribution_message: GroupSenderKeyDistributionMessage
    ciphertext: GroupSenderKeyCiphertext
    key_id: int


def _signal_address_key(sender: SignalAddress) -> str:
    server = sender.server if sender.server is not None else HOST_DOMAIN
    return f"{sender.user}|{server}|{sender.device}"


def _extract_aes_cbc_params(seed: bytes | bytearray) -> tuple[bytes, bytes]:
    if len(seed) < 48:
        raise ValueError("sender key message seed must be at least 48 bytes")
    return bytes(seed[16:48]), bytes(seed[:16])


def _aes_cbc_encrypt_from_seed(
    seed: bytes | bytearray, plaintext: bytes | bytearray
) -> bytes:
    key_bytes, iv = _extract_aes_cbc_params(seed)
    return aes_cbc_encrypt(key_bytes, iv, bytes(plaintext))


def _aes_cbc_decrypt_from_seed(
    seed: bytes | bytearray, ciphertext: bytes | bytearray
) -> bytes:
    key_bytes, iv = _extract_aes_cbc_params(seed)
    return aes_cbc_decrypt(key_bytes, iv, bytes(ciphertext))


class SenderKeyManager:
    """Sender-key group encryption side of Signal.

    Creates and rotates sender keys, encrypts/decrypts group messages, and
    tracks which participants already received the distribution message.
    """

    def __init__(
        self,
        store: WaSenderKeyStore,
        *,
        get_future_messages_max: Callable[[], int] | None = None,
        skip_signature_verification: bool = False,
    ) -> None:
        self._store = store
        self._locks: dict[str, asyncio.Lock] = {}
        self._get_future_messages_max = get_future_messages_max
        self._skip_signature_verification = skip_signature_verification

    async def prepare_group_encryption(
        self,
        group_id: str,
        sender: SignalAddress,
        plaintext: bytes | bytearray,
    ) -> PreparedGroupEncryption:
        """Build the distribution message and ciphertext for ``plaintext``."""
        prepared: PreparedGroupEncryption = await self._run_with_sender_lock(
            group_id, sender, lambda: self._prepare_locked(group_id, sender, plaintext)
        )
        return prepared

    async def filter_participants_needing_distribution(
        self,
        group_id: str,
        sender_key_id: int,
        participants: Sequence[SignalAddress],
    ) -> list[SignalAddress]:
        """Return the participants that lack the current distribution."""
        if len(participants) == 0:
            return []
        distributed = await self._store.get_device_sender_key_distributions(
            group_id, participants
        )
        pending: list[SignalAddress] = []
        for participant, record in zip(participants, distributed):
            if record is None or record.key_id != sender_key_id:
                pending.append(participant)
        return pending

    async def mark_sender_key_distributed(
        self,
        group_id: str,
        sender_key_id: int,
        participants: Sequence[SignalAddress],
    ) -> None:
        """Record that the sender key reached ``participants``."""
        if len(participants) == 0:
            return
        timestamp_ms = int(time.time() * 1000)
        await self._store.upsert_sender_key_distributions(
            [
                SenderKeyDistributionRecord(
                    group_id=group_id,
                    sender=participant,
                    key_id=sender_key_id,
                    timestamp_ms=timestamp_ms,
                )
                for participant in participants
            ]
        )

    async def process_sender_key_distribution_payload(
        self,
        group_id: str,
        sender: SignalAddress,
        payload: bytes | bytearray,
    ) -> SenderKeyRecord:
        """Store an incoming sender-key distribution for later decryption."""
        record: SenderKeyRecord = await self._run_with_sender_lock(
            group_id, sender, lambda: self._process_locked(group_id, sender, payload)
        )
        return record

    async def decrypt_group_message(self, payload: GroupSenderKeyCiphertext) -> bytes:
        """Decrypt an incoming sender-key group ciphertext."""
        plaintext: bytes = await self._run_with_sender_lock(
            payload.group_id,
            payload.sender,
            lambda: self._decrypt_locked(payload),
        )
        return plaintext

    async def _prepare_locked(
        self,
        group_id: str,
        sender: SignalAddress,
        plaintext: bytes | bytearray,
    ) -> PreparedGroupEncryption:
        sender_key = await self._ensure_sender_key_internal(group_id, sender)
        if sender_key.signing_private_key is None:
            raise ValueError("sender private signing key is missing")
        derived = derive_sender_key_msg_key(sender_key.iteration, sender_key.chain_key)
        await self._store.upsert_sender_key(
            replace(
                sender_key,
                chain_key=derived.next_chain_key,
                iteration=derived.message_key.iteration + 1,
            )
        )

        distribution_body = WAProto_pb2.SenderKeyDistributionMessage(
            id=sender_key.key_id,
            iteration=sender_key.iteration,
            chainKey=bytes(sender_key.chain_key),
            signingKey=bytes(sender_key.signing_public_key),
        ).SerializeToString()
        distribution_message = GroupSenderKeyDistributionMessage(
            group_id=group_id,
            axolotl_sender_key_distribution_message=prepend_version(
                distribution_body, SIGNAL_GROUP_VERSION
            ),
        )

        message_payload = _aes_cbc_encrypt_from_seed(
            derived.message_key.seed, plaintext
        )
        sender_key_body = WAProto_pb2.SenderKeyMessage(
            id=sender_key.key_id,
            iteration=derived.message_key.iteration,
            ciphertext=message_payload,
        ).SerializeToString()
        versioned_content = prepend_version(sender_key_body, SIGNAL_GROUP_VERSION)
        signature = xeddsa_sign(
            bytes(sender_key.signing_private_key), versioned_content
        )
        if len(signature) != _SIGNAL_SIGNATURE_LENGTH:
            raise ValueError(f"invalid sender key signature length {len(signature)}")
        return PreparedGroupEncryption(
            distribution_message=distribution_message,
            ciphertext=GroupSenderKeyCiphertext(
                group_id=group_id,
                sender=sender,
                key_id=sender_key.key_id,
                iteration=derived.message_key.iteration,
                ciphertext=concat_bytes([versioned_content, signature]),
            ),
            key_id=sender_key.key_id,
        )

    async def _process_locked(
        self,
        group_id: str,
        sender: SignalAddress,
        payload: bytes | bytearray,
    ) -> SenderKeyRecord:
        if len(group_id) == 0:
            raise ValueError("sender key distribution missing groupId")
        parsed = parse_distribution_payload(payload)
        record = SenderKeyRecord(
            group_id=group_id,
            sender=sender,
            key_id=parsed.key_id,
            iteration=parsed.iteration,
            chain_key=parsed.chain_key,
            signing_public_key=parsed.signing_public_key,
            unused_message_keys=(),
        )
        await self._store.upsert_sender_key(record)
        await self._store.upsert_sender_key_distribution(
            SenderKeyDistributionRecord(
                group_id=group_id,
                sender=sender,
                key_id=parsed.key_id,
                timestamp_ms=int(time.time() * 1000),
            )
        )
        return record

    async def _decrypt_locked(self, payload: GroupSenderKeyCiphertext) -> bytes:
        parsed = parse_sender_key_message(payload.ciphertext)

        sender_key = await self._store.get_device_sender_key(
            payload.group_id, payload.sender
        )
        if sender_key is None:
            raise ValueError("missing sender key")
        if sender_key.key_id != parsed.key_id:
            raise ValueError("sender key id mismatch")

        if payload.key_id is not None and parsed.key_id != payload.key_id:
            raise ValueError("sender key id mismatch")
        if payload.iteration is not None and parsed.iteration != payload.iteration:
            raise ValueError("sender key iteration mismatch")

        if not self._skip_signature_verification:
            signed_content = parsed.version_content_mac[
                : len(parsed.version_content_mac) - _SIGNAL_SIGNATURE_LENGTH
            ]
            signature = parsed.version_content_mac[
                len(parsed.version_content_mac) - _SIGNAL_SIGNATURE_LENGTH :
            ]
            valid_signature = xeddsa_verify(
                to_raw_pub_key(bytes(sender_key.signing_public_key)),
                signed_content,
                signature,
            )
            if not valid_signature:
                raise ValueError("invalid sender key signature")

        future_max: int | None = None
        if self._get_future_messages_max is not None:
            future_max = self._get_future_messages_max()
        selected = select_message_key(sender_key, parsed.iteration, future_max)
        # Keep decrypt + persist ordered: failed decrypt must not advance state.
        plaintext = _aes_cbc_decrypt_from_seed(
            selected.message_key.seed, parsed.ciphertext
        )
        await self._store.upsert_sender_key(selected.updated_record)
        return plaintext

    async def _ensure_sender_key_internal(
        self, group_id: str, sender: SignalAddress
    ) -> SenderKeyRecord:
        existing: SenderKeyRecord | None = await self._store.get_device_sender_key(
            group_id, sender
        )
        if existing is not None:
            return existing
        key_pair = X25519.generate_key_pair()
        key_id = random_int(1, 2_147_483_647)
        chain_key = random_bytes(32)
        created = SenderKeyRecord(
            group_id=group_id,
            sender=sender,
            key_id=key_id,
            iteration=0,
            chain_key=chain_key,
            signing_public_key=to_serialized_pub_key(key_pair.pub_key),
            signing_private_key=bytes(key_pair.priv_key),
            unused_message_keys=(),
        )
        await self._store.upsert_sender_key(created)
        return created

    def _run_with_sender_lock(
        self,
        group_id: str,
        sender: SignalAddress,
        task: Callable[[], Awaitable[Any]],
    ) -> Awaitable[Any]:
        key = f"senderKey:{group_id}:{_signal_address_key(sender)}"
        lock = self._locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[key] = lock

        async def _guarded() -> Any:
            assert lock is not None
            async with lock:
                return await task()

        return _guarded()


__all__ = [
    "GroupSenderKeyCiphertext",
    "GroupSenderKeyDistributionMessage",
    "PreparedGroupEncryption",
    "SenderKeyManager",
]
