"""App-state mutation cryptography (mirrors ``WaAppStateCrypto.ts``).

# DEVIATION: the oracle's crypto methods are ``async`` only because the
# sync client ``await``s them; the work itself is synchronous (HKDF/AES/HMAC
# over in-memory buffers, one CSPRNG draw). They are plain ``def`` here per
# the porting rules for sync crypto, and the randomness comes from the sync
# ``random_bytes`` helper (the ``_async`` suffix is dropped).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from zapy._appstate.constants import (
    APP_STATE_DERIVED_INDEX_KEY_END,
    APP_STATE_DERIVED_KEY_LENGTH,
    APP_STATE_DERIVED_PATCH_MAC_KEY_END,
    APP_STATE_DERIVED_SNAPSHOT_MAC_KEY_END,
    APP_STATE_DERIVED_VALUE_ENCRYPTION_KEY_END,
    APP_STATE_DERIVED_VALUE_MAC_KEY_END,
    APP_STATE_EMPTY_LT_HASH,
    APP_STATE_IV_LENGTH,
    APP_STATE_MAC_OCTET_LENGTH,
    APP_STATE_POINT_SIZE,
    APP_STATE_VALUE_MAC_LENGTH,
    WA_APP_STATE_KDF_INFO,
)
from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import (
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    hmac_sha256_sign,
    hmac_sha512_sign,
)
from zapy._crypto.core.random import random_bytes
from zapy._proto import WAProto_pb2
from zapy._util.bytes import (
    bytes_to_base64,
    concat_bytes,
    encode_utf8_text,
    int_to_bytes,
    uint8_timing_safe_equal,
)
from zapy._util.collections import set_bounded_map_entry
from zapy._util.primitives import normalize_non_negative_integer

DEFAULT_DERIVED_KEYS_CACHE_MAX_SIZE: int = 256


@dataclass(frozen=True, slots=True)
class WaAppStateDerivedKeys:
    """Index/value/snapshot/patch keys derived from one sync key."""

    index_hmac_key: bytes
    value_encryption_aes_key: bytes
    value_mac_hmac_key: bytes
    snapshot_mac_hmac_key: bytes
    patch_mac_hmac_key: bytes


@dataclass(frozen=True, slots=True)
class WaAppStateEncryptedMutation:
    """Encrypted mutation: index MAC plus the IV‖ciphertext‖MAC value blob."""

    index_mac: bytes
    value_blob: bytes
    value_mac: bytes


@dataclass(frozen=True, slots=True)
class WaAppStateLtHashUpdate:
    """Result of a combined subtract+add LT-hash update."""

    hash: bytes
    subtract_result: bytes


@dataclass(frozen=True, slots=True)
class WaAppStateDecryptedMutation:
    """Verified and decrypted mutation with its MACs echoed back."""

    index: str
    value: Any | None
    version: int
    index_mac: bytes
    value_mac: bytes


def _valid_operation(operation: int) -> bool:
    ops = WAProto_pb2.SyncdMutation
    return operation in (ops.SET, ops.REMOVE)


class WaAppStateCrypto:
    """HKDF key derivation (bounded LRU cache), mutation encrypt/decrypt,
    snapshot/patch MAC generation, and LT-hash collection arithmetic."""

    def __init__(
        self,
        derived_keys_cache_max_size: int | float | None = None,
        skip_mac_verification: bool = False,
    ) -> None:
        self._derived_keys_cache: dict[str, WaAppStateDerivedKeys] = {}
        self._derived_keys_cache_max_size = normalize_non_negative_integer(
            derived_keys_cache_max_size, DEFAULT_DERIVED_KEYS_CACHE_MAX_SIZE
        )
        self._skip_mac_verification = skip_mac_verification

    @property
    def is_mac_verification_skipped(self) -> bool:
        """Whether MAC checks are bypassed (test/primary-device path)."""
        return self._skip_mac_verification

    def clear_cache(self) -> None:
        """Empty the derived-keys LRU cache (e.g. after a session reset)."""
        self._derived_keys_cache.clear()

    def derive_keys(self, key_data: bytes | bytearray) -> WaAppStateDerivedKeys:
        """Derive the index/value/snapshot/patch keys from a sync key."""
        cache_key = bytes_to_base64(key_data)
        cached = self._derived_keys_cache.get(cache_key)
        if cached is not None:
            self._touch_derived_keys_cache_entry(cache_key, cached)
            return cached
        derived = hkdf(
            bytes(key_data),
            None,
            WA_APP_STATE_KDF_INFO["MUTATION_KEYS"],
            APP_STATE_DERIVED_KEY_LENGTH,
        )
        index_end = APP_STATE_DERIVED_INDEX_KEY_END
        value_enc_end = APP_STATE_DERIVED_VALUE_ENCRYPTION_KEY_END
        value_mac_end = APP_STATE_DERIVED_VALUE_MAC_KEY_END
        snapshot_end = APP_STATE_DERIVED_SNAPSHOT_MAC_KEY_END
        patch_end = APP_STATE_DERIVED_PATCH_MAC_KEY_END
        keys = WaAppStateDerivedKeys(
            index_hmac_key=derived[:index_end],
            value_encryption_aes_key=derived[index_end:value_enc_end],
            value_mac_hmac_key=derived[value_enc_end:value_mac_end],
            snapshot_mac_hmac_key=derived[value_mac_end:snapshot_end],
            patch_mac_hmac_key=derived[snapshot_end:patch_end],
        )
        self._touch_derived_keys_cache_entry(cache_key, keys)
        return keys

    def generate_index_mac(
        self, index_hmac_key: bytes | bytearray, index_bytes: bytes | bytearray
    ) -> bytes:
        """Compute the HMAC-SHA-256 index MAC over ``index_bytes``."""
        return hmac_sha256_sign(index_hmac_key, bytes(index_bytes))

    def encrypt_mutation(
        self,
        *,
        operation: int,
        key_id: bytes | bytearray,
        key_data: bytes | bytearray,
        index: str,
        value: Any | None,
        version: int,
        iv: bytes | bytearray | None = None,
    ) -> WaAppStateEncryptedMutation:
        """Encrypt one mutation value with AES-CBC plus an HMAC value-MAC."""
        derived_keys = self.derive_keys(key_data)
        index_bytes = encode_utf8_text(index)
        if value is None:
            encoded = WAProto_pb2.SyncActionData(
                index=index_bytes, padding=b"", version=version
            ).SerializeToString()
        elif isinstance(value, Mapping):
            encoded = WAProto_pb2.SyncActionData(
                index=index_bytes, value=dict(value), padding=b"", version=version
            ).SerializeToString()
        else:
            action = WAProto_pb2.SyncActionData(index=index_bytes, padding=b"")
            action.value.CopyFrom(value)
            action.version = version
            encoded = action.SerializeToString()

        iv_bytes = bytes(random_bytes(APP_STATE_IV_LENGTH)) if iv is None else bytes(iv)
        if len(iv_bytes) != APP_STATE_IV_LENGTH:
            raise ValueError(f"invalid IV length {len(iv_bytes)}")

        index_mac = self.generate_index_mac(derived_keys.index_hmac_key, index_bytes)
        cipher_text = aes_cbc_encrypt(
            derived_keys.value_encryption_aes_key, iv_bytes, encoded
        )
        associated_data = self._generate_associated_data(operation, key_id)
        value_mac = self._generate_value_mac(
            derived_keys.value_mac_hmac_key, associated_data, iv_bytes, cipher_text
        )
        return WaAppStateEncryptedMutation(
            index_mac=index_mac,
            value_blob=concat_bytes([iv_bytes, cipher_text, value_mac]),
            value_mac=value_mac,
        )

    def decrypt_mutation(
        self,
        *,
        operation: int,
        key_id: bytes | bytearray,
        key_data: bytes | bytearray,
        index_mac: bytes | bytearray,
        value_blob: bytes | bytearray,
    ) -> WaAppStateDecryptedMutation:
        """Verify and decrypt one app-state mutation."""
        blob = bytes(value_blob)
        if len(blob) < APP_STATE_IV_LENGTH + APP_STATE_VALUE_MAC_LENGTH:
            raise ValueError("invalid mutation value blob")

        derived_keys = self.derive_keys(key_data)
        iv = blob[:APP_STATE_IV_LENGTH]
        mac = blob[len(blob) - APP_STATE_VALUE_MAC_LENGTH :]
        cipher_text = blob[APP_STATE_IV_LENGTH : len(blob) - APP_STATE_VALUE_MAC_LENGTH]

        if not self._skip_mac_verification:
            associated_data = self._generate_associated_data(operation, key_id)
            expected_mac = self._generate_value_mac(
                derived_keys.value_mac_hmac_key, associated_data, iv, cipher_text
            )
            if not uint8_timing_safe_equal(mac, expected_mac):
                raise ValueError("mutation value MAC mismatch")

        plaintext = aes_cbc_decrypt(
            derived_keys.value_encryption_aes_key, iv, cipher_text
        )
        sync_action_data = WAProto_pb2.SyncActionData.FromString(plaintext)
        if not sync_action_data.index:
            raise ValueError("missing sync action index")
        if not sync_action_data.HasField("version"):
            raise ValueError("missing sync action version")

        if not self._skip_mac_verification:
            generated_index_mac = self.generate_index_mac(
                derived_keys.index_hmac_key, bytes(sync_action_data.index)
            )
            if not uint8_timing_safe_equal(generated_index_mac, bytes(index_mac)):
                raise ValueError("mutation index MAC mismatch")

        has_value = sync_action_data.HasField("value")
        value_message = sync_action_data.value if has_value else None
        return WaAppStateDecryptedMutation(
            index=bytes(sync_action_data.index).decode("utf-8", errors="replace"),
            value=value_message,
            version=sync_action_data.version,
            index_mac=bytes(index_mac),
            value_mac=mac,
        )

    def generate_snapshot_mac(
        self,
        key_data: bytes | bytearray,
        lt_hash: bytes | bytearray,
        version: int,
        collection_name: str,
    ) -> bytes:
        """Generate the HMAC-SHA-256 snapshot MAC over LT-hash‖version‖name."""
        derived_keys = self.derive_keys(key_data)
        return hmac_sha256_sign(
            derived_keys.snapshot_mac_hmac_key,
            [
                bytes(lt_hash),
                int_to_bytes(8, version),
                encode_utf8_text(collection_name),
            ],
        )

    def generate_patch_mac(
        self,
        key_data: bytes | bytearray,
        snapshot_mac: bytes | bytearray,
        value_macs: Sequence[bytes | bytearray],
        version: int,
        collection_name: str,
    ) -> bytes:
        """Generate the HMAC-SHA-256 patch MAC binding mutations to a version."""
        derived_keys = self.derive_keys(key_data)
        return hmac_sha256_sign(
            derived_keys.patch_mac_hmac_key,
            [
                bytes(snapshot_mac),
                *(bytes(item) for item in value_macs),
                int_to_bytes(8, version),
                encode_utf8_text(collection_name),
            ],
        )

    def lt_hash_add(
        self, base: bytes | bytearray, add_values: Sequence[bytes | bytearray]
    ) -> bytes:
        """Add value MACs into the running LT-hash digest for a collection."""
        return self._lt_hash_apply(base, add_values, lambda left, right: left + right)

    def lt_hash_subtract(
        self, base: bytes | bytearray, remove_values: Sequence[bytes | bytearray]
    ) -> bytes:
        """Remove value MACs from the running LT-hash digest."""
        return self._lt_hash_apply(
            base, remove_values, lambda left, right: left - right
        )

    def lt_hash_subtract_then_add(
        self,
        base: bytes | bytearray,
        add_values: Sequence[bytes | bytearray],
        remove_values: Sequence[bytes | bytearray],
    ) -> WaAppStateLtHashUpdate:
        """Combined subtract+add LT-hash update used on in-place value changes."""
        subtract_result = self.lt_hash_subtract(base, remove_values)
        result_hash = self.lt_hash_add(subtract_result, add_values)
        return WaAppStateLtHashUpdate(hash=result_hash, subtract_result=subtract_result)

    def _lt_hash_apply(
        self,
        base: bytes | bytearray,
        values: Sequence[bytes | bytearray],
        combine: Callable[[int, int], int],
    ) -> bytes:
        base_bytes = bytes(base)
        if not values:
            return base_bytes
        expanded = [
            hkdf(
                bytes(value),
                None,
                WA_APP_STATE_KDF_INFO["PATCH_INTEGRITY"],
                len(APP_STATE_EMPTY_LT_HASH),
            )
            for value in values
        ]
        out = bytearray(len(base_bytes))
        self._pointwise_with_overflow(base_bytes, expanded[0], combine, out)
        for index in range(1, len(expanded)):
            current = bytes(out)
            self._pointwise_with_overflow(current, expanded[index], combine, out)
        return bytes(out)

    def _pointwise_with_overflow(
        self,
        left: bytes | bytearray,
        right: bytes | bytearray,
        combine: Callable[[int, int], int],
        out: bytearray | None = None,
    ) -> bytes:
        left_bytes = bytes(left)
        right_bytes = bytes(right)
        if len(left_bytes) != len(right_bytes):
            raise ValueError("lt hash input length mismatch")
        if len(left_bytes) % APP_STATE_POINT_SIZE != 0:
            raise ValueError("lt hash input alignment mismatch")
        target = out if out is not None else bytearray(len(left_bytes))
        if len(target) != len(left_bytes):
            raise ValueError("lt hash output length mismatch")
        for offset in range(0, len(left_bytes), APP_STATE_POINT_SIZE):
            value = combine(
                left_bytes[offset] | (left_bytes[offset + 1] << 8),
                right_bytes[offset] | (right_bytes[offset + 1] << 8),
            )
            wrapped = value & 0xFFFF
            target[offset] = wrapped & 0xFF
            target[offset + 1] = (wrapped >> 8) & 0xFF
        return bytes(target)

    def _generate_associated_data(
        self, operation: int, key_id: bytes | bytearray
    ) -> bytes:
        if not _valid_operation(operation):
            raise ValueError(f"unsupported syncd operation {operation}")
        key_bytes = bytes(key_id)
        out = bytearray(1 + len(key_bytes))
        out[0] = operation + 1
        out[1:] = key_bytes
        return bytes(out)

    def _generate_value_mac(
        self,
        value_mac_hmac_key: bytes | bytearray,
        associated_data: bytes | bytearray,
        iv: bytes | bytearray,
        cipher_text: bytes | bytearray,
    ) -> bytes:
        associated = bytes(associated_data)
        octet_length = bytearray(APP_STATE_MAC_OCTET_LENGTH)
        octet_length[len(octet_length) - 1] = len(associated) & 0xFF
        full = hmac_sha512_sign(
            value_mac_hmac_key,
            [associated, bytes(iv), bytes(cipher_text), bytes(octet_length)],
        )
        return full[:APP_STATE_VALUE_MAC_LENGTH]

    def _touch_derived_keys_cache_entry(
        self, cache_key: str, keys: WaAppStateDerivedKeys
    ) -> None:
        if self._derived_keys_cache_max_size <= 0:
            return
        set_bounded_map_entry(
            self._derived_keys_cache, cache_key, keys, self._derived_keys_cache_max_size
        )
