"""Signal sync APIs (mirrors ``src/signal/api/``).

Device, identity, digest, missing-prekey and session-bundle sync plus signed
pre-key rotation, with the shared key-bundle codec, constants and
result-merging helpers.
"""

from __future__ import annotations

from zapy._signal.api.codec import (
    ParsedSignalKeyBundleNode,
    decode_exact_length,
    parse_signal_key_bundle_from_node,
    parse_uint,
)
from zapy._signal.api.constants import (
    SIGNAL_KEY_BUNDLE_TYPE_BYTES,
    SIGNAL_KEY_BUNDLE_TYPE_LENGTH,
    SIGNAL_KEY_DATA_LENGTH,
    SIGNAL_KEY_ID_LENGTH,
    SIGNAL_REGISTRATION_ID_LENGTH,
    SIGNAL_SIGNATURE_LENGTH,
    SIGNAL_SIGNED_PREKEY_ROTATION_INTERVAL_MS,
    SIGNAL_SIGNED_PREKEY_SERVER_ERROR_BACKOFF_MS,
    SIGNAL_UPLOAD_PREKEYS_COUNT,
)
from zapy._signal.api.device_sync import (
    SignalDeviceListEntry,
    SignalDeviceSyncApi,
    SignalLidSyncError,
    SignalLidSyncResult,
    SignalLidSyncStatus,
    SignalUserJidPair,
)
from zapy._signal.api.digest_sync import (
    SignalDigestPrefetchedLocalKeyBundle,
    SignalDigestReason,
    SignalDigestSyncApi,
    SignalDigestValidationResult,
)
from zapy._signal.api.identity_sync import (
    SignalIdentitySyncApi,
    SignalIdentitySyncEntry,
)
from zapy._signal.api.missing_pre_keys_sync import (
    SignalMissingPreKeysDeviceBundle,
    SignalMissingPreKeysDeviceTarget,
    SignalMissingPreKeysSyncApi,
    SignalMissingPreKeysTarget,
    SignalMissingPreKeysUserDevices,
    SignalMissingPreKeysUserError,
    SignalMissingPreKeysUserResult,
)
from zapy._signal.api.prekeys import (
    MissingPreKeysDeviceTarget,
    MissingPreKeysFetchTarget,
    PreKeyUploadFailure,
    build_missing_pre_keys_fetch_iq,
    build_pre_key_upload_iq,
    build_signed_pre_key_rotate_iq,
    parse_pre_key_upload_failure,
)
from zapy._signal.api.result_map import (
    register_parsed_result_by_raw_and_canonical_key,
)
from zapy._signal.api.rotate_key import SignalRotateKeyApi, SignalRotateKeyResult
from zapy._signal.types import (
    SignalAddress,
    SignalPreKeyBundle,
    SignalPreKeyBundleOneTimeKey,
    SignalPreKeyBundleSignedKey,
)
from zapy._signal.api.session_sync import (
    SignalSessionKeyBundleError,
    SignalSessionKeyBundleResult,
    SignalSessionKeyBundleSuccess,
    SignalSessionKeyBundleTarget,
    SignalSessionSyncApi,
)

__all__ = [
    "MissingPreKeysDeviceTarget",
    "MissingPreKeysFetchTarget",
    "ParsedSignalKeyBundleNode",
    "PreKeyUploadFailure",
    "SignalAddress",
    "SignalDeviceListEntry",
    "SignalDeviceSyncApi",
    "SignalDigestPrefetchedLocalKeyBundle",
    "SignalDigestReason",
    "SignalDigestSyncApi",
    "SignalDigestValidationResult",
    "SignalIdentitySyncApi",
    "SignalIdentitySyncEntry",
    "SignalLidSyncError",
    "SignalLidSyncResult",
    "SignalLidSyncStatus",
    "SignalMissingPreKeysDeviceBundle",
    "SignalMissingPreKeysDeviceTarget",
    "SignalMissingPreKeysSyncApi",
    "SignalMissingPreKeysTarget",
    "SignalMissingPreKeysUserDevices",
    "SignalMissingPreKeysUserError",
    "SignalMissingPreKeysUserResult",
    "SignalPreKeyBundle",
    "SignalPreKeyBundleOneTimeKey",
    "SignalPreKeyBundleSignedKey",
    "SignalRotateKeyApi",
    "SignalRotateKeyResult",
    "SignalSessionKeyBundleError",
    "SignalSessionKeyBundleResult",
    "SignalSessionKeyBundleSuccess",
    "SignalSessionKeyBundleTarget",
    "SignalSessionSyncApi",
    "SIGNAL_KEY_BUNDLE_TYPE_BYTES",
    "SIGNAL_KEY_BUNDLE_TYPE_LENGTH",
    "SIGNAL_KEY_DATA_LENGTH",
    "SIGNAL_KEY_ID_LENGTH",
    "SIGNAL_REGISTRATION_ID_LENGTH",
    "SIGNAL_SIGNATURE_LENGTH",
    "SIGNAL_SIGNED_PREKEY_ROTATION_INTERVAL_MS",
    "SIGNAL_SIGNED_PREKEY_SERVER_ERROR_BACKOFF_MS",
    "SIGNAL_UPLOAD_PREKEYS_COUNT",
    "SignalUserJidPair",
    "build_missing_pre_keys_fetch_iq",
    "build_pre_key_upload_iq",
    "build_signed_pre_key_rotate_iq",
    "decode_exact_length",
    "parse_pre_key_upload_failure",
    "parse_signal_key_bundle_from_node",
    "parse_uint",
    "register_parsed_result_by_raw_and_canonical_key",
]
