"""Error-to-retry-reason mapping (mirrors ``src/retry/reason.ts``)."""

from __future__ import annotations

from zapy._retry.constants import RETRY_REASON, WaRetryReasonCode
from zapy._util.primitives import to_error

MatcherAlternative = str | tuple[str, ...]

_RETRY_REASON_MATCHERS: list[tuple[tuple[MatcherAlternative, ...], int]] = [
    (("no session", "session not found"), RETRY_REASON["SignalErrorNoSession"]),
    (("invalid key id",), RETRY_REASON["SignalErrorInvalidKeyId"]),
    (("invalid key",), RETRY_REASON["SignalErrorInvalidKey"]),
    (
        (
            "invalid signal message",
            "invalid prekey signal message",
            "invalid sender key message",
        ),
        RETRY_REASON["SignalErrorInvalidMessage"],
    ),
    (("invalid signature",), RETRY_REASON["SignalErrorInvalidSignature"]),
    (
        ("too far in future", "too many messages in future", "future message"),
        RETRY_REASON["SignalErrorFutureMessage"],
    ),
    (
        ("invalid message mac", "invalid mac"),
        RETRY_REASON["SignalErrorBadMac"],
    ),
    (("invalid session",), RETRY_REASON["SignalErrorInvalidSession"]),
    (("invalid message key",), RETRY_REASON["SignalErrorInvalidMsgKey"]),
    (
        (("broadcast", "ephemeral"),),
        RETRY_REASON["BadBroadcastEphemeralSetting"],
    ),
    (
        ("unknown companion", "unknown device"),
        RETRY_REASON["UnknownCompanionNoPrekey"],
    ),
    (("adv",), RETRY_REASON["AdvFailure"]),
    (
        (("status", "revoke", "delay"),),
        RETRY_REASON["StatusRevokeDelay"],
    ),
]


def _matcher_matches(candidates: tuple[MatcherAlternative, ...], message: str) -> bool:
    for candidate in candidates:
        if isinstance(candidate, tuple):
            if all(part in message for part in candidate):
                return True
        elif candidate in message:
            return True
    return False


def map_retry_reason_from_error(error: object) -> WaRetryReasonCode | None:
    """Map a decryption/Signal error to the retry `error` attribute value."""
    message = str(to_error(error)).lower()
    for candidates, code in _RETRY_REASON_MATCHERS:
        if _matcher_matches(candidates, message):
            return code
    return None
