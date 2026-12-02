"""Signal upload/validation tunables (mirrors ``src/signal/api/constants.ts``)."""

from __future__ import annotations

SIGNAL_UPLOAD_PREKEYS_COUNT: int = 812
SIGNAL_SIGNED_PREKEY_ROTATION_INTERVAL_MS: int = 27 * 24 * 60 * 60 * 1_000
SIGNAL_SIGNED_PREKEY_SERVER_ERROR_BACKOFF_MS: int = 24 * 60 * 60 * 1_000
SIGNAL_KEY_BUNDLE_TYPE_BYTES: bytes = bytes([5])
SIGNAL_KEY_BUNDLE_TYPE_LENGTH: int = 1

SIGNAL_REGISTRATION_ID_LENGTH: int = 4
SIGNAL_KEY_ID_LENGTH: int = 3
SIGNAL_KEY_DATA_LENGTH: int = 32
SIGNAL_SIGNATURE_LENGTH: int = 64
