"""Retry receipt/error reason codes (mirrors ``src/retry/constants.ts``)."""

from __future__ import annotations

MAX_RETRY_ATTEMPTS: int = 5
RETRY_KEYS_MIN_COUNT: int = 2
RETRY_OUTBOUND_TTL_MS: int = 60 * 1000
RETRY_RECEIPT_VERSION: str = "1"

RETRY_REASON: dict[str, int] = {
    "UnknownError": 0,
    "SignalErrorNoSession": 1,
    "SignalErrorInvalidKey": 2,
    "SignalErrorInvalidKeyId": 3,
    "SignalErrorInvalidMessage": 4,
    "SignalErrorInvalidSignature": 5,
    "SignalErrorFutureMessage": 6,
    "SignalErrorBadMac": 7,
    "SignalErrorInvalidSession": 8,
    "SignalErrorInvalidMsgKey": 9,
    "BadBroadcastEphemeralSetting": 10,
    "UnknownCompanionNoPrekey": 11,
    "AdvFailure": 12,
    "StatusRevokeDelay": 13,
}

WaRetryReasonCode = int
"""Numeric retry-reason code (mirrors ``WaRetryReasonCode``)."""
