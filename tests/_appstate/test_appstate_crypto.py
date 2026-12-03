"""Port of ``src/appstate/crypto/__tests__/appstate-crypto.test.ts``.

# DEVIATION: the oracle's crypto methods are ``async``; the Python port is
synchronous (the work is pure in-memory crypto plus one CSPRNG draw), so the
calls below drop the ``await``.
"""

from __future__ import annotations

import struct
from collections.abc import Callable

import pytest

from zapy._appstate.constants import APP_STATE_EMPTY_LT_HASH, WA_APP_STATE_KDF_INFO
from zapy._appstate.crypto import WaAppStateCrypto
from zapy._crypto.core.hkdf import hkdf
from zapy._proto import WAProto_pb2
from zapy._util.bytes import bytes_to_hex


def _expand(value: bytes) -> bytes:
    return hkdf(value, None, WA_APP_STATE_KDF_INFO["PATCH_INTEGRITY"], 128)


def _reference_apply(
    base: bytes,
    values: list[bytes],
    combine: Callable[[int, int], int],
) -> bytes:
    current = base
    for value in values:
        expanded = _expand(value)
        out = bytearray(len(current))
        for offset in range(0, len(current), 2):
            left = struct.unpack_from("<H", current, offset)[0]
            right = struct.unpack_from("<H", expanded, offset)[0]
            combined = combine(left, right) & 0xFFFF
            struct.pack_into("<H", out, offset, combined)
        current = bytes(out)
    return current


def test_appstate_crypto_encrypts_decrypts_and_computes_hash_transitions() -> None:
    crypto = WaAppStateCrypto()
    key_id = bytes([0, 1, 2, 3, 4, 5])
    key_data = bytes([9] * 32)

    encrypted = crypto.encrypt_mutation(
        operation=WAProto_pb2.SyncdMutation.SET,
        key_id=key_id,
        key_data=key_data,
        index="chat:1",
        value={"timestamp": 123},
        version=1,
        iv=bytes([1] * 16),
    )

    decrypted = crypto.decrypt_mutation(
        operation=WAProto_pb2.SyncdMutation.SET,
        key_id=key_id,
        key_data=key_data,
        index_mac=encrypted.index_mac,
        value_blob=encrypted.value_blob,
    )

    assert decrypted.index == "chat:1"
    assert decrypted.version == 1

    snapshot_mac = crypto.generate_snapshot_mac(
        key_data, APP_STATE_EMPTY_LT_HASH, 1, "regular"
    )
    patch_mac = crypto.generate_patch_mac(
        key_data, snapshot_mac, [encrypted.value_mac], 1, "regular"
    )

    assert len(snapshot_mac) > 0
    assert len(patch_mac) > 0

    updated = crypto.lt_hash_subtract_then_add(
        APP_STATE_EMPTY_LT_HASH, [encrypted.value_mac], []
    )
    assert len(updated.hash) == len(APP_STATE_EMPTY_LT_HASH)


def test_appstate_crypto_rejects_tampered_value_and_index_macs() -> None:
    crypto = WaAppStateCrypto()
    key_id = bytes([0, 1, 2, 3, 4, 5])
    key_data = bytes([9] * 32)

    encrypted = crypto.encrypt_mutation(
        operation=WAProto_pb2.SyncdMutation.SET,
        key_id=key_id,
        key_data=key_data,
        index="chat:1",
        value={"timestamp": 123},
        version=1,
        iv=bytes([1] * 16),
    )

    tampered_value_blob = bytearray(encrypted.value_blob)
    tampered_value_blob[-1] ^= 0x01
    with pytest.raises(ValueError, match="mutation value MAC mismatch"):
        crypto.decrypt_mutation(
            operation=WAProto_pb2.SyncdMutation.SET,
            key_id=key_id,
            key_data=key_data,
            index_mac=encrypted.index_mac,
            value_blob=bytes(tampered_value_blob),
        )

    tampered_index_mac = bytearray(encrypted.index_mac)
    tampered_index_mac[0] ^= 0x01
    with pytest.raises(ValueError, match="mutation index MAC mismatch"):
        crypto.decrypt_mutation(
            operation=WAProto_pb2.SyncdMutation.SET,
            key_id=key_id,
            key_data=key_data,
            index_mac=bytes(tampered_index_mac),
            value_blob=encrypted.value_blob,
        )


def test_appstate_crypto_bypasses_mac_checks_when_skip_set() -> None:
    crypto = WaAppStateCrypto(None, True)
    key_id = bytes([0, 1, 2, 3, 4, 5])
    key_data = bytes([9] * 32)

    encrypted = crypto.encrypt_mutation(
        operation=WAProto_pb2.SyncdMutation.SET,
        key_id=key_id,
        key_data=key_data,
        index="chat:1",
        value={"timestamp": 123},
        version=1,
        iv=bytes([1] * 16),
    )

    tampered_value_blob = bytearray(encrypted.value_blob)
    tampered_value_blob[-1] ^= 0x01
    tampered_index_mac = bytearray(encrypted.index_mac)
    tampered_index_mac[0] ^= 0x01

    decrypted = crypto.decrypt_mutation(
        operation=WAProto_pb2.SyncdMutation.SET,
        key_id=key_id,
        key_data=key_data,
        index_mac=bytes(tampered_index_mac),
        value_blob=bytes(tampered_value_blob),
    )
    assert decrypted.index == "chat:1"
    assert decrypted.version == 1
    assert crypto.is_mac_verification_skipped is True


def test_appstate_lt_hash_add_subtract_matches_reference_implementation() -> None:
    crypto = WaAppStateCrypto()

    values: list[bytes] = []
    for i in range(12):
        values.append(bytes((i * 37 + j * 251 + 13) & 0xFF for j in range(32)))
    base = bytes((j * 199 + 7) & 0xFF for j in range(len(APP_STATE_EMPTY_LT_HASH)))

    added = crypto.lt_hash_add(base, values)
    assert list(added) == list(
        _reference_apply(base, values, lambda left, right: left + right)
    )

    subtracted = crypto.lt_hash_subtract(added, values[:5])
    assert list(subtracted) == list(
        _reference_apply(added, values[:5], lambda left, right: left - right)
    )

    round_trip = crypto.lt_hash_subtract(added, values)
    assert list(round_trip) == list(base)
    assert bytes_to_hex(round_trip) == bytes_to_hex(base)
