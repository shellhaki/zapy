"""Retry receipt handling and replay (mirrors ``src/retry/``)."""

from __future__ import annotations

from zapy._retry.codec import decode_retry_replay_payload, encode_retry_replay_payload
from zapy._retry.constants import (
    MAX_RETRY_ATTEMPTS,
    RETRY_KEYS_MIN_COUNT,
    RETRY_OUTBOUND_TTL_MS,
    RETRY_RECEIPT_VERSION,
    RETRY_REASON,
    WaRetryReasonCode,
)
from zapy._retry.parse import parse_retry_receipt_request, pick_retry_state_max
from zapy._retry.reason import map_retry_reason_from_error
from zapy._retry.replay import (
    RetryMessageClient,
    RetrySessionResolver,
    RetrySignalProtocol,
    WaRetryReplayService,
    WaRetryReplayServiceOptions,
)
from zapy._retry.tracker import (
    OutboundRetryTrackHint,
    OutboundRetryTracker,
    create_outbound_retry_tracker,
)
from zapy._retry.types import (
    WaParsedRetryRequest,
    WaRetryDecryptFailureContext,
    WaRetryEncryptedReplayPayload,
    WaRetryKey,
    WaRetryKeyBundle,
    WaRetryOpaqueNodeReplayPayload,
    WaRetryOutboundMessageRecord,
    WaRetryOutboundMode,
    WaRetryOutboundState,
    WaRetryPlaintextReplayPayload,
    WaRetryReceiptType,
    WaRetryReplayPayload,
    WaRetryStoredReplayPayload,
)

__all__ = [
    "MAX_RETRY_ATTEMPTS",
    "RETRY_KEYS_MIN_COUNT",
    "RETRY_OUTBOUND_TTL_MS",
    "RETRY_RECEIPT_VERSION",
    "RETRY_REASON",
    "OutboundRetryTrackHint",
    "OutboundRetryTracker",
    "RetryMessageClient",
    "RetrySessionResolver",
    "RetrySignalProtocol",
    "WaParsedRetryRequest",
    "WaRetryDecryptFailureContext",
    "WaRetryEncryptedReplayPayload",
    "WaRetryKey",
    "WaRetryKeyBundle",
    "WaRetryOpaqueNodeReplayPayload",
    "WaRetryOutboundMessageRecord",
    "WaRetryOutboundMode",
    "WaRetryOutboundState",
    "WaRetryPlaintextReplayPayload",
    "WaRetryReasonCode",
    "WaRetryReceiptType",
    "WaRetryReplayPayload",
    "WaRetryReplayService",
    "WaRetryReplayServiceOptions",
    "WaRetryStoredReplayPayload",
    "create_outbound_retry_tracker",
    "decode_retry_replay_payload",
    "encode_retry_replay_payload",
    "map_retry_reason_from_error",
    "parse_retry_receipt_request",
    "pick_retry_state_max",
]
