"""Retry receipt/request record shapes (mirrors ``src/retry/types.ts``)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

WaRetryReceiptType = str
"""`retry` or `enc_rekey_retry` receipt type."""

WaRetryOutboundMode = str
"""`plaintext`, `encrypted`, or `opaque_node`."""

WaRetryOutboundState = str
"""`pending`, `delivered`, `read`, `played`, or `ineligible`."""


@dataclass(frozen=True, slots=True)
class WaRetryKey:
    """One pre-key reference inside a retry key bundle."""

    id: int
    public_key: bytes
    signature: bytes | None = None


@dataclass(frozen=True, slots=True)
class WaRetryKeyBundle:
    """Identity + pre-keys accompanying a retry receipt."""

    identity: bytes
    skey: WaRetryKey
    device_identity: bytes | None = None
    key: WaRetryKey | None = None


@dataclass(frozen=True, slots=True)
class WaParsedRetryRequest:
    """A parsed incoming `receipt` retry request."""

    type: str
    stanza_id: str
    sender_jid: str
    offline: bool
    is_lid: bool
    original_msg_id: str
    retry_count: int
    reg_id: int
    participant: str | None = None
    recipient: str | None = None
    retry_reason: int | None = None
    t: str | None = None
    key_bundle: WaRetryKeyBundle | None = None


@dataclass(frozen=True, slots=True)
class WaRetryDecryptFailureContext:
    """Message that failed to decrypt, plus its addressing."""

    message_node: Any
    stanza_id: str
    sender_jid: str
    participant: str | None = None
    recipient: str | None = None
    t: str | None = None


@dataclass(frozen=True, slots=True)
class WaRetryPlaintextReplayPayload:
    """Stored plaintext replay payload."""

    mode: str
    to: str
    type: str
    plaintext: bytes
    status_setting: str | None = None


@dataclass(frozen=True, slots=True)
class WaRetryEncryptedReplayPayload:
    """Stored encrypted replay payload."""

    mode: str
    to: str
    type: str
    enc_type: str
    ciphertext: bytes
    participant: str | None = None


@dataclass(frozen=True, slots=True)
class WaRetryOpaqueNodeReplayPayload:
    """Stored raw-node replay payload."""

    mode: str
    node: bytes


WaRetryReplayPayload = (
    WaRetryPlaintextReplayPayload
    | WaRetryEncryptedReplayPayload
    | WaRetryOpaqueNodeReplayPayload
)
"""Any stored replay payload shape."""

WaRetryStoredReplayPayload = bytes | WaRetryReplayPayload
"""On-disk (encoded) or in-memory replay payload."""


@dataclass(frozen=True, slots=True)
class WaRetryOutboundMessageRecord:
    """An outbound message kept for later retry replay."""

    message_id: str
    to_jid: str
    replay_mode: str
    replay_payload: bytes | WaRetryReplayPayload
    state: str
    updated_at_ms: int
    expires_at_ms: int
    eligible_requester_device_jids: tuple[str, ...] | None = None
    delivered_requester_device_jids: tuple[str, ...] | None = None
