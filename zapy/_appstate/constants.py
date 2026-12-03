"""App-state sync constants (mirrors ``src/appstate/constants.ts``).

The ``WA_APP_STATE_*`` tables are verbatim copies of
``src/protocol/appstate.ts``. They live here (rather than
``zapy._protocol``) because the app-state layer is the only consumer and
the scope of this port forbids touching sibling packages.
"""

from __future__ import annotations

APP_STATE_DERIVED_KEY_LENGTH: int = 160
APP_STATE_DERIVED_INDEX_KEY_END: int = 32
APP_STATE_DERIVED_VALUE_ENCRYPTION_KEY_END: int = 64
APP_STATE_DERIVED_VALUE_MAC_KEY_END: int = 96
APP_STATE_DERIVED_SNAPSHOT_MAC_KEY_END: int = 128
APP_STATE_DERIVED_PATCH_MAC_KEY_END: int = 160

APP_STATE_VALUE_MAC_LENGTH: int = 32
APP_STATE_MAC_OCTET_LENGTH: int = 8
APP_STATE_IV_LENGTH: int = 16
APP_STATE_LT_HASH_SIZE: int = 128
APP_STATE_POINT_SIZE: int = 2

APP_STATE_EMPTY_LT_HASH: bytes = bytes(APP_STATE_LT_HASH_SIZE)
APP_STATE_DEFAULT_COLLECTION_VERSION: int = 0

# Verbatim ``src/protocol/appstate.ts``.
WA_APP_STATE_COLLECTIONS: dict[str, str] = {
    "REGULAR": "regular",
    "REGULAR_LOW": "regular_low",
    "REGULAR_HIGH": "regular_high",
    "CRITICAL_BLOCK": "critical_block",
    "CRITICAL_UNBLOCK_LOW": "critical_unblock_low",
}

# Verbatim ``src/protocol/appstate.ts``.
WA_APP_STATE_COLLECTION_STATES: dict[str, str] = {
    "SUCCESS": "success",
    "SUCCESS_HAS_MORE": "success_has_more",
    "CONFLICT": "conflict",
    "CONFLICT_HAS_MORE": "conflict_has_more",
    "ERROR_RETRY": "error_retry",
    "ERROR_FATAL": "error_fatal",
    "BLOCKED": "blocked",
}

# Verbatim ``src/protocol/appstate.ts``.
WA_APP_STATE_ERROR_CODES: dict[str, str] = {
    "CONFLICT": "409",
    "BAD_REQUEST": "400",
    "NOT_FOUND": "404",
    "NOT_ALLOWED": "405",
    "NOT_ACCEPTABLE": "406",
}

# Verbatim ``src/protocol/appstate.ts``.
WA_APP_STATE_SYNC_DATA_TYPE: dict[str, str] = {
    "PATCH": "Patch",
    "SNAPSHOT": "Snapshot",
    "LOCAL": "Local",
}

# Verbatim ``src/protocol/appstate.ts``.
WA_APP_STATE_KEY_TYPES: dict[str, str] = {
    "MD_APP_STATE": "md-app-state",
    "MD_MSG_HIST": "md-msg-hist",
}

# Verbatim ``src/protocol/appstate.ts`` (``TEXT_ENCODER.encode(...)``).
WA_APP_STATE_KDF_INFO: dict[str, bytes] = {
    "MUTATION_KEYS": b"WhatsApp Mutation Keys",
    "PATCH_INTEGRITY": b"WhatsApp Patch Integrity",
}

APP_STATE_DEFAULT_COLLECTIONS: tuple[str, ...] = (
    WA_APP_STATE_COLLECTIONS["CRITICAL_UNBLOCK_LOW"],
    WA_APP_STATE_COLLECTIONS["CRITICAL_BLOCK"],
    WA_APP_STATE_COLLECTIONS["REGULAR_LOW"],
    WA_APP_STATE_COLLECTIONS["REGULAR"],
    WA_APP_STATE_COLLECTIONS["REGULAR_HIGH"],
)
"""Default sync scope (verbatim ``APP_STATE_DEFAULT_COLLECTIONS``)."""
