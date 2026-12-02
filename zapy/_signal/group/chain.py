"""Sender-key chain ratchet (mirrors ``src/signal/group/SenderKeyChain.ts``)."""

from __future__ import annotations

from dataclasses import dataclass, replace

from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import hmac_sha256_sign
from zapy._signal.group import (
    CHAIN_KEY_LABEL,
    MAX_UNUSED_KEYS,
    MESSAGE_KEY_LABEL,
    SENDER_KEY_FUTURE_MESSAGES_MAX,
    WHISPER_GROUP_INFO,
    SenderKeyRecord,
    SenderMessageKey,
)
from zapy._util.bytes import assert_byte_length


@dataclass(frozen=True, slots=True)
class SenderKeyMessageKeyDerivation:
    """Next chain key plus the message key derived from it."""

    next_chain_key: bytes
    message_key: SenderMessageKey


@dataclass(frozen=True, slots=True)
class SenderKeyMessageKeySelection:
    """Selected message key plus the record advanced past it."""

    message_key: SenderMessageKey
    updated_record: SenderKeyRecord


def select_message_key(
    sender_key: SenderKeyRecord,
    target_iteration: int,
    future_messages_max: int | None = None,
) -> SenderKeyMessageKeySelection:
    """Advance ``sender_key`` to ``target_iteration`` and return its message key."""
    limit = (
        SENDER_KEY_FUTURE_MESSAGES_MAX
        if future_messages_max is None
        else future_messages_max
    )
    delta = target_iteration - sender_key.iteration
    if delta > limit:
        raise ValueError("sender key message is too far in future")

    current_unused = list(sender_key.unused_message_keys or ())
    if delta < 0:
        found_index = next(
            (
                index
                for index, entry in enumerate(current_unused)
                if entry.iteration == target_iteration
            ),
            -1,
        )
        if found_index == -1:
            raise ValueError("sender key message iteration is stale")
        message_key = current_unused.pop(found_index)
        return SenderKeyMessageKeySelection(
            message_key=message_key,
            updated_record=replace(
                sender_key, unused_message_keys=tuple(current_unused)
            ),
        )

    chain_key = _ensure_chain_key(sender_key.chain_key)
    first_derived = _derive_sender_key_msg_key_from_chain_key(
        sender_key.iteration, chain_key
    )
    chain_key = first_derived.next_chain_key
    message_key = first_derived.message_key
    if delta == 0:
        return SenderKeyMessageKeySelection(
            message_key=message_key,
            updated_record=replace(
                sender_key,
                iteration=target_iteration + 1,
                chain_key=chain_key,
                unused_message_keys=tuple(current_unused),
            ),
        )
    next_unused = current_unused[:]

    overflow = delta + len(current_unused) - MAX_UNUSED_KEYS
    if overflow > 0:
        del next_unused[:overflow]
        overflow -= len(current_unused)

    for iteration in range(sender_key.iteration + 1, target_iteration + 1):
        if overflow > 0:
            overflow -= 1
        else:
            next_unused.append(message_key)
        derived = _derive_sender_key_msg_key_from_chain_key(iteration, chain_key)
        chain_key = derived.next_chain_key
        message_key = derived.message_key

    return SenderKeyMessageKeySelection(
        message_key=message_key,
        updated_record=replace(
            sender_key,
            iteration=target_iteration + 1,
            chain_key=chain_key,
            unused_message_keys=tuple(next_unused),
        ),
    )


def derive_sender_key_msg_key(
    iteration: int, chain_key: bytes | bytearray
) -> SenderKeyMessageKeyDerivation:
    """Derive the message key for ``iteration`` from ``chain_key``."""
    return _derive_sender_key_msg_key_from_chain_key(
        iteration, _ensure_chain_key(chain_key)
    )


def _ensure_chain_key(chain_key: bytes | bytearray) -> bytes:
    assert_byte_length(chain_key, 32, "sender key chainKey must be 32 bytes")
    return bytes(chain_key)


def _derive_sender_key_msg_key_from_chain_key(
    iteration: int, chain_key: bytes
) -> SenderKeyMessageKeyDerivation:
    next_chain_raw = hmac_sha256_sign(chain_key, CHAIN_KEY_LABEL)
    message_input_key = hmac_sha256_sign(chain_key, MESSAGE_KEY_LABEL)
    next_chain_key = next_chain_raw[:32]
    message_seed = hkdf(message_input_key, None, WHISPER_GROUP_INFO, 50)
    return SenderKeyMessageKeyDerivation(
        next_chain_key=next_chain_key,
        message_key=SenderMessageKey(iteration=iteration, seed=message_seed),
    )
