"""Retry coordinator (mirrors ``src/client/coordinators/WaRetryCoordinator.ts``).

Record shapes and parse/reason helpers below intentionally mirror the
coordinator's own dialect from the oracle (defaults, ``stanza_from`` alias);
the canonical ``zapy._retry`` copies back them and are used at the resend
boundary (:func:`_to_retry_outbound_record`). Actual resends run through the
real :class:`zapy._retry.replay.WaRetryReplayService`.
"""

from __future__ import annotations

import asyncio
import base64
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, cast

from zapy._retry import types as _retry_types
from zapy._retry.replay import WaRetryReplayService, WaRetryReplayServiceOptions

from zapy._auth.types import WaAuthCredentials
from zapy._crypto.core.keys import to_raw_pub_key
from zapy._infra.log import Logger
from zapy._infra.perf import BoundedTaskQueue, BoundedTaskQueueFullError
from zapy._message.context_info import proto_message_to_dict
from zapy._message.primitives.ack import WA_MESSAGE_TAGS, WA_MESSAGE_TYPES
from zapy._message.primitives.incoming import (
    WaIncomingMessageEvent,
    build_recovered_incoming_event,
    is_group_or_broadcast_jid,
    resolve_unavailable_message_kind,
    to_user_jid,
)
from zapy._message.primitives.peer_data_operation import PeerDataOperationRequester
from zapy._proto import WAProto_pb2
from zapy._signal.api.codec import (
    decode_exact_length,
    parse_signal_key_bundle_from_node,
    parse_uint,
)
from zapy._signal.api.constants import SIGNAL_REGISTRATION_ID_LENGTH
from zapy._signal.api.missing_pre_keys_sync import SignalMissingPreKeysUserError
from zapy._signal.api.prekeys import (
    MissingPreKeysDeviceTarget,
    MissingPreKeysFetchTarget,
)
from zapy._signal.registration.keygen import generate_pre_key_pair
from zapy._signal.session import normalize_device_jid, parse_signal_address_from_jid
from zapy._signal.types import (
    SignalAddress,
    SignalPreKeyBundle,
    SignalPreKeyBundleOneTimeKey,
    SignalPreKeyBundleSignedKey,
)
from zapy._store.contracts.pre_key import WaPreKeyStore
from zapy._store.contracts.retry import WaRetryStore
from zapy._store.contracts.sender_key import WaSenderKeyStore
from zapy._store.contracts.session import WaSessionStore
from zapy._store.contracts.signal import WaSignalStore
from zapy._transport.node.builders.retry import (
    RetryKey,
    RetryKeyBundle,
    RetryReceiptNodeInput,
    build_retry_receipt_node,
)
from zapy._transport.node.helpers import find_node_children_by_tags
from zapy._transport.types import BinaryNode
from zapy._util.bytes import uint8_equal
from zapy._util.collections import set_bounded_map_entry
from zapy._util.primitives import parse_optional_int, to_error

# Verbatim ``src/retry/constants.ts``.
MAX_RETRY_ATTEMPTS: int = 5
RETRY_KEYS_MIN_COUNT: int = 2
RETRY_OUTBOUND_TTL_MS: int = 60 * 1000
RETRY_RECEIPT_VERSION: str = "1"

# Verbatim ``src/retry/constants.ts`` (``WaRetryReasonCode`` values).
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

# Verbatim ``src/protocol/defaults.ts`` (hosted-device id; the hosted servers
# already live in ``zapy._protocol.defaults``).
_HOSTED_DEVICE_ID: int = 99
_HOSTED_SERVER: str = "hosted"
_HOSTED_LID_SERVER: str = "hosted.lid"

# Coordinator-local tunables (verbatim ``WaRetryCoordinator.ts``).
_RETRY_CLEANUP_INTERVAL_MS = 30_000
_RETRY_SESSION_BASE_KEY_CACHE_MAX_ENTRIES = 8_192
_DECRYPT_FAILURE_QUEUE_MAX_SIZE = 1_024
_DECRYPT_FAILURE_QUEUE_MAX_CONCURRENCY = 8
_PLACEHOLDER_RESEND_RETRY_THRESHOLD = 4
_PLACEHOLDER_RESEND_BATCH_SIZE = 32
_PLACEHOLDER_RESEND_DEBOUNCE_SECONDS = 0.2
_PLACEHOLDER_RESEND_FALLBACK_MAX_AGE_DAYS = 14
_PLACEHOLDER_RESEND_IN_FLIGHT_MAX = 256
_PLACEHOLDER_RESEND_TIMEOUT_MS = 120_000
_DAY_SECONDS = 24 * 60 * 60
_PLACEHOLDER_RESEND_SKIP_SUBTYPE_BY_KIND: dict[str, str] = {
    "bot": "bot_unavailable_fanout",
    "hosted": "hosted_unavailable_fanout",
    "view_once": "view_once_unavailable_fanout",
    "sender_drop": "acp_unavailable_fanout",
}
_PLACEHOLDER_RESEND_SKIP_SUBTYPES = frozenset(
    _PLACEHOLDER_RESEND_SKIP_SUBTYPE_BY_KIND.values()
)
# Verbatim ``PeerDataOperationRequestType.PLACEHOLDER_MESSAGE_RESEND``.
_PLACEHOLDER_MESSAGE_RESEND_REQUEST_TYPE: int = (
    WAProto_pb2.Message.PeerDataOperationRequestType.Value("PLACEHOLDER_MESSAGE_RESEND")
)

WaRetryOutboundState = Literal["pending", "delivered", "read", "played", "ineligible"]

_RETRY_STATE_RANK: dict[str, int] = {
    "pending": 0,
    "delivered": 1,
    "read": 2,
    "played": 3,
    "ineligible": 4,
}


def pick_retry_state_max(
    left: WaRetryOutboundState, right: WaRetryOutboundState
) -> WaRetryOutboundState:
    """Return whichever retry state is more advanced (verbatim ``retry/parse.ts``)."""
    return left if _RETRY_STATE_RANK[left] >= _RETRY_STATE_RANK[right] else right


def _retry_reason_name(code: int | None) -> str | None:
    """Reason name for a retry-reason code (verbatim ``WaRetryCoordinator.ts``)."""
    if code is None:
        return None
    for name, value in RETRY_REASON.items():
        if value == code:
            return name
    return "unknown"


def _remote_retry_reason_log_fields(reason: int | None) -> dict[str, Any]:
    """Log fields describing a remote retry reason."""
    return {
        "hasRemoteRetryReason": reason is not None,
        "remoteRetryReason": reason if reason is not None else None,
        "remoteRetryReasonName": _retry_reason_name(reason)
        or "missing_in_retry_receipt",
    }


def is_hosted_device_jid(jid: str) -> bool:
    """Whether the JID refers to a hosted device (verbatim ``protocol/jid.ts``)."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        return False
    server = jid[at_index + 1 :]
    if server == _HOSTED_SERVER or server == _HOSTED_LID_SERVER:
        return True
    colon_index = jid.find(":")
    if colon_index < 0 or colon_index >= at_index - 1:
        return False
    device_segment = jid[colon_index + 1 : at_index]
    if not device_segment or not device_segment.isdigit():
        return False
    device_id = int(device_segment)
    if device_id > 2**53 - 1:
        return False
    return device_id == _HOSTED_DEVICE_ID


# Verbatim ``src/retry/reason.ts``.
_RETRY_REASON_MATCHER_LIST: list[tuple[list[str | list[str]], int]] = [
    (
        [
            "no session",
            "session not found",
        ],
        RETRY_REASON["SignalErrorNoSession"],
    ),
    (["invalid key id"], RETRY_REASON["SignalErrorInvalidKeyId"]),
    (["invalid key"], RETRY_REASON["SignalErrorInvalidKey"]),
    (
        [
            "invalid signal message",
            "invalid prekey signal message",
            "invalid sender key message",
        ],
        RETRY_REASON["SignalErrorInvalidMessage"],
    ),
    (["invalid signature"], RETRY_REASON["SignalErrorInvalidSignature"]),
    (
        ["too far in future", "too many messages in future", "future message"],
        RETRY_REASON["SignalErrorFutureMessage"],
    ),
    (["invalid message mac", "invalid mac"], RETRY_REASON["SignalErrorBadMac"]),
    (["invalid session"], RETRY_REASON["SignalErrorInvalidSession"]),
    (["invalid message key"], RETRY_REASON["SignalErrorInvalidMsgKey"]),
    (
        [["broadcast", "ephemeral"]],
        RETRY_REASON["BadBroadcastEphemeralSetting"],
    ),
    (
        ["unknown companion", "unknown device"],
        RETRY_REASON["UnknownCompanionNoPrekey"],
    ),
    (["adv"], RETRY_REASON["AdvFailure"]),
    (
        [["status", "revoke", "delay"]],
        RETRY_REASON["StatusRevokeDelay"],
    ),
]


def map_retry_reason_from_error(error: object) -> int | None:
    """Map a decrypt/Signal error to a retry-receipt reason code (verbatim)."""
    message = str(to_error(error)).lower()
    for candidates, code in _RETRY_REASON_MATCHER_LIST:
        for candidate in candidates:
            if isinstance(candidate, list):
                if all(part in message for part in candidate):
                    return code
            elif candidate in message:
                return code
    return None


@dataclass(frozen=True, slots=True)
class WaRetryParsedKey:
    """One key entry of a parsed retry key bundle."""

    id: int
    public_key: bytes
    signature: bytes | None = None


@dataclass(frozen=True, slots=True)
class WaRetryParsedKeyBundle:
    """Key bundle parsed from a retry receipt."""

    identity: bytes
    skey: WaRetryParsedKey
    key: WaRetryParsedKey | None = None
    device_identity: bytes | None = None


@dataclass(frozen=True, slots=True)
class WaParsedRetryRequest:
    """Parsed incoming retry/rekey-retry receipt (verbatim ``retry/types.ts``)."""

    type: str
    stanza_id: str
    sender_jid: str
    original_msg_id: str
    retry_count: int
    reg_id: int
    participant: str | None = None
    recipient: str | None = None
    offline: bool = False
    is_lid: bool = False
    retry_reason: int | None = None
    t: str | None = None
    key_bundle: WaRetryParsedKeyBundle | None = None


@dataclass(frozen=True, slots=True)
class WaRetryDecryptFailureContext:
    """Context for one undecryptable inbound stanza."""

    message_node: BinaryNode
    stanza_id: str
    sender_jid: str
    participant: str | None = None
    recipient: str | None = None
    t: str | None = None

    @property
    def stanza_from(self) -> str:
        """Alias matching the oracle's ``context.from`` field name."""
        return self.sender_jid


@dataclass(frozen=True, slots=True)
class WaRetryOutboundMessageRecord:
    """Outbound message tracked for retry replay."""

    message_id: str
    to_jid: str
    replay_mode: str
    replay_payload: Any
    state: WaRetryOutboundState
    updated_at_ms: int
    expires_at_ms: int
    eligible_requester_device_jids: tuple[str, ...] | None = None
    delivered_requester_device_jids: tuple[str, ...] | None = None


@dataclass(frozen=True, slots=True)
class WaRetryReplayPayload:
    """Payload a retry resend replays (plaintext/encrypted/opaque-node)."""

    mode: str
    to: str
    type: str
    plaintext: bytes | None = None
    ciphertext: bytes | None = None
    node: bytes | None = None
    enc_type: str | None = None
    participant: str | None = None
    status_setting: str | None = None


def _validate_retry_receipt_to_attr(
    to: str | None, expected_to_jids: list[str] | None
) -> None:
    """Reject receipts not addressed to this device (verbatim ``retry/parse.ts``)."""
    if not to or not expected_to_jids:
        return
    try:
        normalized_to = normalize_device_jid(to)
    except ValueError:
        raise ValueError("retry receipt has invalid to attr")
    for expected in expected_to_jids:
        trimmed = expected.strip() if expected else ""
        if not trimmed:
            continue
        try:
            if normalize_device_jid(trimmed) == normalized_to:
                return
        except ValueError:
            continue
    raise ValueError("retry receipt to attr does not match local device")


def _parse_retry_key_bundle(node: BinaryNode | None) -> WaRetryParsedKeyBundle | None:
    """Parse the ``<keys>`` bundle of a retry receipt."""
    if node is None:
        return None
    parsed = parse_signal_key_bundle_from_node(node, "retry.keys")
    one_time = parsed.one_time_key
    return WaRetryParsedKeyBundle(
        identity=parsed.identity,
        device_identity=parsed.device_identity,
        key=(
            WaRetryParsedKey(id=one_time.id, public_key=one_time.public_key)
            if one_time is not None
            else None
        ),
        skey=WaRetryParsedKey(
            id=parsed.signed_key.id,
            public_key=parsed.signed_key.public_key,
            signature=parsed.signed_key.signature,
        ),
    )


def parse_retry_receipt_request(
    node: BinaryNode, expected_to_jids: list[str] | None = None
) -> WaParsedRetryRequest | None:
    """Parse an incoming retry/rekey-retry receipt (verbatim ``retry/parse.ts``).

    Returns ``None`` when the stanza is not a retry receipt; raises when
    required attrs/children are missing.
    """
    if node.tag != WA_MESSAGE_TAGS["RECEIPT"]:
        return None
    receipt_type = node.attrs.get("type")
    if receipt_type not in (
        WA_MESSAGE_TYPES["RECEIPT_TYPE_RETRY"],
        WA_MESSAGE_TYPES["RECEIPT_TYPE_ENC_REKEY_RETRY"],
    ):
        return None
    stanza_id = node.attrs.get("id")
    sender_jid = node.attrs.get("from")
    if not stanza_id or not sender_jid:
        raise ValueError("retry receipt is missing id/from attrs")
    _validate_retry_receipt_to_attr(node.attrs.get("to"), expected_to_jids)
    retry_node, registration_node, keys_node = find_node_children_by_tags(
        node, ["retry", "registration", "keys"]
    )
    if retry_node is None:
        raise ValueError("retry receipt is missing retry child")
    if registration_node is None:
        raise ValueError("retry receipt is missing registration child")
    original_msg_id = retry_node.attrs.get("id")
    if not original_msg_id:
        raise ValueError("retry receipt is missing retry.id")
    registration = decode_exact_length(
        registration_node.content, "retry.registration", SIGNAL_REGISTRATION_ID_LENGTH
    )
    retry_count = parse_optional_int(retry_node.attrs.get("count")) or 0
    return WaParsedRetryRequest(
        type=receipt_type,
        stanza_id=stanza_id,
        sender_jid=sender_jid,
        participant=node.attrs.get("participant"),
        recipient=node.attrs.get("recipient"),
        offline="offline" in node.attrs,
        is_lid=node.attrs.get("is_lid") == "true",
        original_msg_id=original_msg_id,
        retry_count=retry_count,
        retry_reason=parse_optional_int(
            retry_node.attrs.get("error") or node.attrs.get("error")
        ),
        t=retry_node.attrs.get("t") or node.attrs.get("t"),
        reg_id=parse_uint(registration, "retry.registration"),
        key_bundle=_parse_retry_key_bundle(keys_node),
    )


def _to_retry_outbound_record(
    outbound: WaRetryOutboundMessageRecord,
) -> _retry_types.WaRetryOutboundMessageRecord:
    """Convert the coordinator record to the canonical ``zapy._retry`` shape."""
    payload = outbound.replay_payload
    if isinstance(payload, (bytes, bytearray)):
        stored: bytes | _retry_types.WaRetryReplayPayload = bytes(payload)
    elif isinstance(
        payload,
        (
            _retry_types.WaRetryPlaintextReplayPayload,
            _retry_types.WaRetryEncryptedReplayPayload,
            _retry_types.WaRetryOpaqueNodeReplayPayload,
        ),
    ):
        stored = payload
    elif isinstance(payload, dict):
        stored = _payload_from_mapping(payload)
    else:
        stored = _payload_from_object(payload)
    return _retry_types.WaRetryOutboundMessageRecord(
        message_id=outbound.message_id,
        to_jid=outbound.to_jid,
        replay_mode=outbound.replay_mode,
        replay_payload=stored,
        state=outbound.state,
        updated_at_ms=outbound.updated_at_ms,
        expires_at_ms=outbound.expires_at_ms,
        eligible_requester_device_jids=outbound.eligible_requester_device_jids,
        delivered_requester_device_jids=outbound.delivered_requester_device_jids,
    )


def _payload_from_mapping(
    payload: Mapping[str, Any],
) -> _retry_types.WaRetryReplayPayload:
    mode = payload.get("mode")
    if mode == "plaintext":
        return _retry_types.WaRetryPlaintextReplayPayload(
            mode="plaintext",
            to=str(payload["to"]),
            type=str(payload["type"]),
            plaintext=bytes(payload["plaintext"]),
            status_setting=payload.get("status_setting"),
        )
    if mode == "encrypted":
        return _retry_types.WaRetryEncryptedReplayPayload(
            mode="encrypted",
            to=str(payload["to"]),
            type=str(payload["type"]),
            enc_type=str(payload["enc_type"]),
            ciphertext=bytes(payload["ciphertext"]),
            participant=payload.get("participant"),
        )
    if mode == "opaque_node":
        return _retry_types.WaRetryOpaqueNodeReplayPayload(
            mode="opaque_node", node=bytes(payload["node"])
        )
    raise ValueError(f"unsupported retry replay payload mode: {mode!r}")


def _payload_from_object(payload: Any) -> _retry_types.WaRetryReplayPayload:
    mode = payload.mode
    if mode == "plaintext":
        return _retry_types.WaRetryPlaintextReplayPayload(
            mode="plaintext",
            to=str(payload.to),
            type=str(payload.type),
            plaintext=bytes(payload.plaintext),
            status_setting=getattr(payload, "status_setting", None),
        )
    if mode == "encrypted":
        return _retry_types.WaRetryEncryptedReplayPayload(
            mode="encrypted",
            to=str(payload.to),
            type=str(payload.type),
            enc_type=str(payload.enc_type),
            ciphertext=bytes(payload.ciphertext),
            participant=getattr(payload, "participant", None),
        )
    if mode == "opaque_node":
        return _retry_types.WaRetryOpaqueNodeReplayPayload(
            mode="opaque_node", node=bytes(payload.node)
        )
    raise ValueError(f"unsupported retry replay payload mode: {mode!r}")


@dataclass(frozen=True, slots=True)
class RetryAuthorization:
    """Whether a retry request may trigger a resend."""

    authorized: bool
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class RetryDecryptFailurePreparation:
    """Prepared retry receipt for one decrypt failure."""

    registration_id: int
    retry_count: int
    retry_reason: int | None
    timestamp: str
    retry_keys: RetryKeyBundle | None = None
    delegated_to_placeholder_resend: bool = False


@dataclass(frozen=True, slots=True)
class RetryResendPreparation:
    """Validated retry request ready to resend."""

    requester_jid: str
    requester_address: SignalAddress
    requester_normalized_device_jid: str
    outbound: WaRetryOutboundMessageRecord


@dataclass(frozen=True, slots=True)
class PlaceholderResendQueueItem:
    """One queued placeholder-message resend request."""

    remote_jid: str
    id: str
    from_me: bool
    participant: str | None = None


@dataclass(frozen=True, slots=True)
class RetrySessionBaseKeySnapshot:
    """Cached session base key used to detect resend loops."""

    base_key: bytes
    expires_at_ms: int


def resolve_placeholder_resend_skip_subtype(node: BinaryNode) -> str | None:
    """Placeholder subtype the primary never resends, or ``None`` when recoverable."""
    subtype = node.attrs.get("subtype")
    if isinstance(subtype, str) and subtype in _PLACEHOLDER_RESEND_SKIP_SUBTYPES:
        return subtype
    kind = resolve_unavailable_message_kind(node)
    if kind is None or kind == "other":
        return None
    return _PLACEHOLDER_RESEND_SKIP_SUBTYPE_BY_KIND.get(kind)


def _now_ms() -> int:
    """Current time in milliseconds (mirrors ``Date.now()``)."""
    return int(time.time() * 1000)


def _now_seconds() -> float:
    """Current time in seconds (mirrors ``Date.now() / 1000``)."""
    return time.time()


def _try_as_number(value: Any) -> float | int | None:
    """Return ``value`` as a number, else ``None`` (verbatim ``tryAsNumber``)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        finite = value == value and value not in (float("inf"), float("-inf"))
        return value if finite else None
    if isinstance(value, str):
        normalized = value.strip()
        if not normalized:
            return None
        try:
            parsed = float(normalized)
        except ValueError:
            return None
        finite = parsed == parsed and parsed not in (float("inf"), float("-inf"))
        return parsed if finite else None
    return None


def _build_retry_ack_node(receipt_node: BinaryNode) -> BinaryNode:
    """Build the ack for a consumed retry receipt.

    Mirrors the fallthrough receipt branch of ``buildAckNode``; moves to
    ``zapy._transport.node.builders.global_`` once that ports the branch.
    """
    attrs: dict[str, str] = {"class": WA_MESSAGE_TAGS["RECEIPT"]}
    attrs["type"] = WA_MESSAGE_TYPES["RECEIPT_TYPE_RETRY"]
    if receipt_node.attrs.get("id"):
        attrs["id"] = receipt_node.attrs["id"]
    if receipt_node.attrs.get("from"):
        attrs["to"] = receipt_node.attrs["from"]
    if receipt_node.attrs.get("participant"):
        attrs["participant"] = receipt_node.attrs["participant"]
    return BinaryNode(tag="ack", attrs=attrs)


def _build_message_ack_node(
    *,
    node: BinaryNode,
    stanza_id: str,
    to: str,
    sender: str | None,
    participant: str | None,
    error: int,
) -> BinaryNode:
    """Build ``<ack class=message error=…/>`` echoing a stanza.

    Mirrors the ``message`` branch of ``buildAckNode``; moves to
    ``zapy._transport.node.builders.global_`` once that ports the branch.
    """
    attrs: dict[str, str] = {
        "id": stanza_id,
        "to": to,
        "class": WA_MESSAGE_TYPES["ACK_CLASS_MESSAGE"],
        "error": str(error),
    }
    stanza_type = node.attrs.get("type")
    if stanza_type:
        attrs["type"] = stanza_type
    resolved_participant = (
        participant if participant is not None else node.attrs.get("participant")
    )
    if resolved_participant:
        attrs["participant"] = resolved_participant
    if sender:
        attrs["from"] = sender
    return BinaryNode(tag="ack", attrs=attrs)


@dataclass
class WaRetryCoordinatorOptions:
    """Injected dependencies of :class:`WaRetryCoordinator`."""

    logger: Logger
    retry_store: WaRetryStore
    signal_store: WaSignalStore
    pre_key_store: WaPreKeyStore
    session_store: WaSessionStore
    sender_key_store: WaSenderKeyStore
    signal_protocol: Any
    session_resolver: Any
    signal_device_sync: Any
    signal_missing_pre_keys_sync: Any
    message_client: Any
    send_node: Callable[[BinaryNode], Awaitable[None]]
    get_current_credentials: Callable[[], WaAuthCredentials | None]
    resolve_user_icdc: Callable[[str], Awaitable[Any | None]] | None = None
    peer_data_operation: PeerDataOperationRequester | None = None
    emit_incoming_message: Callable[[WaIncomingMessageEvent], None] | None = None
    is_mobile_primary: Callable[[], bool] | None = None
    resolve_privacy_token_node: Callable[[str], Awaitable[BinaryNode | None]] | None = (
        None
    )
    get_ab_prop_number: Callable[[str], float | int | None] | None = None


class WaRetryCoordinator:
    """Handles decrypt-failure retry receipts and incoming retry requests."""

    def __init__(self, options: WaRetryCoordinatorOptions) -> None:
        self._deps = options
        self._retry_ttl_ms: int | None = None
        self._replay = WaRetryReplayService(
            WaRetryReplayServiceOptions(
                logger=options.logger,
                message_client=options.message_client,
                signal_protocol=options.signal_protocol,
                session_resolver=options.session_resolver,
                get_current_credentials=options.get_current_credentials,
                is_mobile_primary=options.is_mobile_primary,
                resolve_user_icdc=options.resolve_user_icdc,
                resolve_privacy_token_node=options.resolve_privacy_token_node,
            )
        )
        self._retry_processing_by_message_id: dict[str, asyncio.Task[None]] = {}
        self._retry_session_base_keys: dict[str, RetrySessionBaseKeySnapshot] = {}
        self._next_retry_cleanup_at_ms = 0
        self._placeholder_in_flight: set[str] = set()
        self._placeholder_queue: list[PlaceholderResendQueueItem] = []
        self._placeholder_timer: asyncio.TimerHandle | None = None
        self._decrypt_failure_queue = BoundedTaskQueue(
            _DECRYPT_FAILURE_QUEUE_MAX_SIZE, _DECRYPT_FAILURE_QUEUE_MAX_CONCURRENCY
        )

    async def _get_retry_ttl_ms(self) -> int:
        if self._retry_ttl_ms is None:
            # DEVIATION: the zapy store contract is async while the TS one is
            # sync; test fakes may also return the value directly.
            raw: Any = self._deps.retry_store.get_ttl_ms()
            if asyncio.iscoroutine(raw) or asyncio.isfuture(raw):
                raw = await raw
            self._retry_ttl_ms = raw if raw is not None else RETRY_OUTBOUND_TTL_MS
        return self._retry_ttl_ms

    async def on_decrypt_failure(
        self, context: WaRetryDecryptFailureContext, error: object
    ) -> bool:
        """Schedule retry handling for one decrypt failure; always ``True``."""
        # Deferred to the bounded queue: building the receipt inline would stall
        # the inbound node pipeline.
        future = self._decrypt_failure_queue.enqueue(
            lambda: self._handle_decrypt_failure(context, error)
        )

        def _on_done(done: asyncio.Future[object]) -> None:
            try:
                exception = done.exception()
            except asyncio.CancelledError:
                return
            if exception is None:
                return
            if isinstance(exception, BoundedTaskQueueFullError):
                self._deps.logger.warn(
                    "decrypt-failure retry dropped: queue saturated",
                    {
                        "id": context.stanza_id,
                        "from": context.sender_jid,
                        "participant": context.participant,
                    },
                )
                return
            self._deps.logger.warn(
                "failed to schedule decrypt-failure retry",
                {
                    "id": context.stanza_id,
                    "from": context.sender_jid,
                    "participant": context.participant,
                    "message": str(to_error(exception)),
                },
            )

        future.add_done_callback(_on_done)
        return True

    async def _handle_decrypt_failure(
        self, context: WaRetryDecryptFailureContext, error: object
    ) -> None:
        try:
            prepared = await self._prepare_decrypt_failure_retry(context, error)
            if prepared is not None and not prepared.delegated_to_placeholder_resend:
                await self._send_decrypt_failure_retry_receipt(context, prepared)
            # Ack the failed stanza even on the give-up path: the retry receipt
            # asks for a resend but does not consume the message, so without the
            # ack it is redelivered on every offline resume.
            await self._send_decrypt_failure_ack(context)
        except Exception as send_error:
            self._deps.logger.warn(
                "failed to send retry receipt for decrypt failure",
                {
                    "id": context.stanza_id,
                    "from": context.sender_jid,
                    "participant": context.participant,
                    "message": str(to_error(send_error)),
                },
            )

    async def handle_incoming_retry_receipt(self, receipt_node: BinaryNode) -> None:
        """Handle one incoming retry/rekey-retry receipt stanza."""
        if not self._is_retry_receipt_node(receipt_node):
            return
        should_ack = False
        try:
            await self._maybe_cleanup_retry_store(_now_ms())
            expected_to_jids: list[str] = []
            credentials = self._deps.get_current_credentials()
            me_jid = (credentials.me_jid or "").strip() if credentials else ""
            me_lid = (credentials.me_lid or "").strip() if credentials else ""
            if me_jid:
                expected_to_jids.append(me_jid)
            if me_lid:
                expected_to_jids.append(me_lid)
            request = parse_retry_receipt_request(
                receipt_node, expected_to_jids or None
            )
            if request is None:
                return
            should_ack = True
            await self._handle_parsed_retry_request(receipt_node, request)
        except Exception as error:
            self._deps.logger.warn(
                "failed handling incoming retry request",
                {
                    "id": receipt_node.attrs.get("id"),
                    "from": receipt_node.attrs.get("from"),
                    "participant": receipt_node.attrs.get("participant"),
                    "message": str(to_error(error)),
                },
            )
        finally:
            if should_ack:
                await self._send_retry_ack_safe(receipt_node)

    def _is_retry_receipt_node(self, node: BinaryNode) -> bool:
        return node.tag == WA_MESSAGE_TAGS["RECEIPT"] and node.attrs.get("type") in (
            WA_MESSAGE_TYPES["RECEIPT_TYPE_RETRY"],
            WA_MESSAGE_TYPES["RECEIPT_TYPE_ENC_REKEY_RETRY"],
        )

    async def _prepare_decrypt_failure_retry(
        self, context: WaRetryDecryptFailureContext, error: object
    ) -> RetryDecryptFailurePreparation | None:
        now_ms = _now_ms()
        registration_info = await self._deps.signal_store.get_registration_info()
        if registration_info is None:
            self._deps.logger.warn(
                "retry receipt skipped: missing local registration info",
                {"id": context.stanza_id, "from": context.sender_jid},
            )
            return None
        requester = context.participant or context.sender_jid
        ttl_ms = await self._get_retry_ttl_ms()
        expires_at_ms = now_ms + ttl_ms
        retry_count = await self._deps.retry_store.increment_inbound_counter(
            context.stanza_id, requester, now_ms, expires_at_ms
        )
        if retry_count > MAX_RETRY_ATTEMPTS:
            # Give up past the ceiling: each attempt rebuilds an expensive keys
            # section, so an uncapped retry on redelivered backlog hammers the store.
            self._deps.logger.debug(
                "retry receipt skipped: inbound retry limit exceeded",
                {
                    "id": context.stanza_id,
                    "from": context.sender_jid,
                    "participant": context.participant,
                    "retryCount": retry_count,
                },
            )
            return None
        delegated_to_placeholder_resend = (
            retry_count >= _PLACEHOLDER_RESEND_RETRY_THRESHOLD
            and self._enqueue_placeholder_resend(context)
        )
        if delegated_to_placeholder_resend:
            return RetryDecryptFailurePreparation(
                registration_id=registration_info.registration_id,
                retry_count=retry_count,
                retry_reason=map_retry_reason_from_error(error),
                timestamp=context.t or str(now_ms // 1000),
                delegated_to_placeholder_resend=True,
            )
        sender_device_jid = context.participant or context.sender_jid
        force_keys_for_hosted = bool(sender_device_jid) and is_hosted_device_jid(
            sender_device_jid
        )
        keys: RetryKeyBundle | None = None
        if force_keys_for_hosted or retry_count >= RETRY_KEYS_MIN_COUNT:
            keys = await self._build_retry_keys_section(
                bytes(registration_info.identity_key_pair.pub_key),
                stanza_id=context.stanza_id,
                sender_jid=context.sender_jid,
            )
        return RetryDecryptFailurePreparation(
            registration_id=registration_info.registration_id,
            retry_count=retry_count,
            retry_reason=map_retry_reason_from_error(error),
            timestamp=context.t or str(now_ms // 1000),
            retry_keys=keys,
            delegated_to_placeholder_resend=False,
        )

    async def _send_decrypt_failure_retry_receipt(
        self,
        context: WaRetryDecryptFailureContext,
        prepared: RetryDecryptFailurePreparation,
    ) -> None:
        receipt_node = build_retry_receipt_node(
            RetryReceiptNodeInput(
                stanza_id=context.stanza_id,
                to=context.sender_jid,
                participant=context.participant,
                recipient=context.recipient,
                original_msg_id=context.stanza_id,
                retry_count=prepared.retry_count,
                t=prepared.timestamp,
                registration_id=prepared.registration_id,
                error=prepared.retry_reason,
                category_peer=context.message_node.attrs.get("category") == "peer",
                keys=prepared.retry_keys,
            )
        )
        await self._deps.send_node(receipt_node)
        self._deps.logger.trace(
            "sent retry receipt for decrypt failure",
            {
                "id": context.stanza_id,
                "to": context.sender_jid,
                "participant": context.participant,
                "recipient": context.recipient,
                "retryCount": prepared.retry_count,
                "reason": prepared.retry_reason,
                "withKeys": prepared.retry_keys is not None,
            },
        )

    async def _send_decrypt_failure_ack(
        self, context: WaRetryDecryptFailureContext
    ) -> None:
        if not context.stanza_id or not context.sender_jid:
            return
        try:
            credentials = self._deps.get_current_credentials()
            await self._deps.send_node(
                _build_message_ack_node(
                    node=context.message_node,
                    stanza_id=context.stanza_id,
                    to=context.sender_jid,
                    sender=credentials.me_jid if credentials else None,
                    participant=context.participant,
                    error=500,
                )
            )
            self._deps.logger.trace(
                "acked undecryptable stanza",
                {
                    "id": context.stanza_id,
                    "from": context.sender_jid,
                    "participant": context.participant,
                },
            )
        except Exception as error:
            self._deps.logger.warn(
                "failed to ack undecryptable stanza",
                {
                    "id": context.stanza_id,
                    "from": context.sender_jid,
                    "participant": context.participant,
                    "message": str(to_error(error)),
                },
            )

    async def _handle_parsed_retry_request(
        self, receipt_node: BinaryNode, request: WaParsedRetryRequest
    ) -> None:
        if request.type == WA_MESSAGE_TYPES["RECEIPT_TYPE_ENC_REKEY_RETRY"]:
            self._deps.logger.debug(
                "received enc_rekey_retry request (voip path deferred)",
                {
                    "id": request.stanza_id,
                    "originalMsgId": request.original_msg_id,
                    "from": request.sender_jid,
                    "participant": request.participant,
                    "remoteRetryCount": request.retry_count,
                    **_remote_retry_reason_log_fields(request.retry_reason),
                },
            )
            return
        await self._run_retry_task_serialized(
            request.original_msg_id,
            lambda: self._process_retry_request(request),
        )

    async def _process_retry_request(self, request: WaParsedRetryRequest) -> None:
        prepared = await self._prepare_retry_resend(request)
        if prepared is None:
            return
        request_logger_extra = {
            "id": request.stanza_id,
            "originalMsgId": request.original_msg_id,
            "requester": prepared.requester_jid,
        }
        resend_result = await self._replay.resend_outbound_message(
            _to_retry_outbound_record(prepared.outbound),
            prepared.requester_jid,
            request.retry_count,
        )
        if resend_result == "ineligible":
            self._deps.logger.debug(
                "retry request marked ineligible for resend",
                {**request_logger_extra, "mode": prepared.outbound.replay_mode},
            )
            return
        self._deps.logger.debug(
            "retry request processed and resent",
            {
                **request_logger_extra,
                "mode": prepared.outbound.replay_mode,
                "remoteRetryCount": request.retry_count,
                **_remote_retry_reason_log_fields(request.retry_reason),
            },
        )

    async def _prepare_retry_resend(
        self, request: WaParsedRetryRequest
    ) -> RetryResendPreparation | None:
        requester_jid = request.participant or request.sender_jid or None
        if not requester_jid:
            self._deps.logger.warn(
                "retry request ignored: missing requester jid",
                {
                    "id": request.stanza_id,
                    "originalMsgId": request.original_msg_id,
                },
            )
            return None
        try:
            parsed = parse_signal_address_from_jid(requester_jid)
            requester_address = parsed
            requester_normalized_device_jid = normalize_device_jid(requester_jid)
        except ValueError as error:
            self._deps.logger.debug(
                "retry request rejected: invalid requester jid",
                {
                    "id": request.stanza_id,
                    "originalMsgId": request.original_msg_id,
                    "requester": requester_jid,
                    "message": str(to_error(error)),
                },
            )
            return None
        if request.retry_count >= MAX_RETRY_ATTEMPTS:
            self._deps.logger.debug(
                "retry request rejected: retry count exceeded",
                {
                    "id": request.stanza_id,
                    "originalMsgId": request.original_msg_id,
                    "requester": requester_jid,
                    "remoteRetryCount": request.retry_count,
                    **_remote_retry_reason_log_fields(request.retry_reason),
                },
            )
            return None
        raw_outbound = await self._deps.retry_store.get_outbound_message(
            request.original_msg_id
        )
        if raw_outbound is None:
            self._deps.logger.debug(
                "retry request ignored: outbound message not found",
                {
                    "id": request.stanza_id,
                    "originalMsgId": request.original_msg_id,
                    "requester": requester_jid,
                },
            )
            return None
        outbound = _coerce_outbound_record(raw_outbound)
        session_ready = await self._update_local_session_from_retry_request(
            request, requester_jid, requester_address, requester_normalized_device_jid
        )
        if not session_ready:
            self._deps.logger.debug(
                "retry request rejected: missing compatible session",
                {
                    "id": request.stanza_id,
                    "originalMsgId": request.original_msg_id,
                    "requester": requester_jid,
                    "remoteRetryCount": request.retry_count,
                    **_remote_retry_reason_log_fields(request.retry_reason),
                },
            )
            return None
        authorization = await self._authorize_retry_request(
            request,
            outbound,
            requester_jid,
            requester_address,
            requester_normalized_device_jid,
        )
        if not authorization.authorized:
            self._deps.logger.debug(
                "retry request rejected",
                {
                    "id": request.stanza_id,
                    "originalMsgId": request.original_msg_id,
                    "requester": requester_jid,
                    "reason": authorization.reason,
                    "remoteRetryCount": request.retry_count,
                    **_remote_retry_reason_log_fields(request.retry_reason),
                },
            )
            return None
        return RetryResendPreparation(
            requester_jid=requester_jid,
            requester_address=requester_address,
            requester_normalized_device_jid=requester_normalized_device_jid,
            outbound=outbound,
        )

    async def track_outbound_receipt(self, receipt_node: BinaryNode) -> None:
        """Advance outbound retry state from a non-retry receipt."""
        if receipt_node.tag != WA_MESSAGE_TAGS["RECEIPT"]:
            return
        message_id = receipt_node.attrs.get("id")
        if not message_id:
            return
        receipt_type = receipt_node.attrs.get("type")
        if receipt_type in (
            WA_MESSAGE_TYPES["RECEIPT_TYPE_RETRY"],
            WA_MESSAGE_TYPES["RECEIPT_TYPE_ENC_REKEY_RETRY"],
        ):
            return
        next_state = self._map_outbound_state_from_receipt_type(receipt_type)
        if next_state is None:
            return

        async def _track() -> None:
            raw_current = await self._deps.retry_store.get_outbound_message(message_id)
            if raw_current is None:
                return
            current = _coerce_outbound_record(raw_current)
            now_ms = _now_ms()
            ttl_ms = await self._get_retry_ttl_ms()
            expires_at_ms = now_ms + ttl_ms
            merged = pick_retry_state_max(current.state, next_state)
            if merged != current.state:
                await self._deps.retry_store.update_outbound_message_state(
                    message_id, merged, now_ms, expires_at_ms
                )
            requester_jid = receipt_node.attrs.get(
                "participant"
            ) or receipt_node.attrs.get("from")
            if not requester_jid:
                return
            try:
                await self._deps.retry_store.mark_outbound_requester_delivered(
                    message_id,
                    normalize_device_jid(requester_jid),
                    now_ms,
                    expires_at_ms,
                )
            except Exception as error:
                self._deps.logger.warn(
                    "failed to update outbound requester delivery state",
                    {
                        "id": message_id,
                        "requester": requester_jid,
                        "message": str(to_error(error)),
                    },
                )

        await self._run_retry_task_serialized(message_id, _track)

    async def _run_retry_task_serialized(
        self, message_id: str, task: Callable[[], Awaitable[None]]
    ) -> None:
        previous = self._retry_processing_by_message_id.get(message_id)

        async def _run() -> None:
            if previous is not None:
                try:
                    await previous
                except Exception:
                    pass
            await task()

        current = asyncio.ensure_future(_run())

        async def _guarded() -> None:
            try:
                await current
            except Exception:
                pass

        tracker = asyncio.ensure_future(_guarded())
        self._retry_processing_by_message_id[message_id] = tracker
        try:
            await current
        finally:
            if self._retry_processing_by_message_id.get(message_id) is tracker:
                del self._retry_processing_by_message_id[message_id]

    async def _build_retry_keys_section(
        self, identity: bytes, *, stanza_id: str, sender_jid: str
    ) -> RetryKeyBundle | None:
        signed_pre_key = await self._deps.signal_store.get_signed_pre_key()
        pre_key = await self._deps.pre_key_store.get_or_gen_single_pre_key(
            generate_pre_key_pair
        )
        if signed_pre_key is None:
            self._deps.logger.warn(
                "retry keys section skipped: signed prekey unavailable",
                {"id": stanza_id, "from": sender_jid},
            )
            return None
        await self._deps.pre_key_store.mark_key_as_uploaded(pre_key.key_id)
        credentials = self._deps.get_current_credentials()
        signed_identity = credentials.signed_pre_identity if credentials else None
        device_identity: bytes | None = None
        if signed_identity is not None:
            if isinstance(signed_identity, (bytes, bytearray)):
                device_identity = bytes(signed_identity)
            else:
                serialize = getattr(signed_identity, "SerializeToString", None)
                if callable(serialize):
                    device_identity = bytes(serialize())
        return RetryKeyBundle(
            identity=to_raw_pub_key(identity),
            key=RetryKey(
                id=pre_key.key_id,
                public_key=to_raw_pub_key(bytes(pre_key.key_pair.pub_key)),
            ),
            skey=RetryKey(
                id=signed_pre_key.key_id,
                public_key=to_raw_pub_key(bytes(signed_pre_key.key_pair.pub_key)),
                signature=bytes(signed_pre_key.signature),
            ),
            device_identity=device_identity,
        )

    async def _update_local_session_from_retry_request(
        self,
        request: WaParsedRetryRequest,
        requester_jid: str,
        requester_address: SignalAddress,
        requester_normalized_device_jid: str,
    ) -> bool:
        await self._mark_retry_requester_sender_key_as_stale(
            request, requester_jid, requester_address
        )
        current_session = await self._deps.session_store.get_session(requester_address)
        reg_id_mismatch = (
            current_session is not None
            and request.reg_id > 0
            and current_session.remote.reg_id != request.reg_id
        )
        if reg_id_mismatch and request.key_bundle is None:
            await self._deps.session_store.delete_session(requester_address)
        if request.key_bundle is not None:
            bundle = request.key_bundle
            if bundle.key is None or not bundle.skey.signature:
                return False
            if request.offline:
                if current_session is None:
                    self._deps.logger.debug(
                        "retry request rejected: offline retry missing session",
                        {
                            "id": request.stanza_id,
                            "originalMsgId": request.original_msg_id,
                            "requester": requester_jid,
                            "remoteRetryCount": request.retry_count,
                            **_remote_retry_reason_log_fields(request.retry_reason),
                        },
                    )
                    await self._deps.session_store.delete_session(requester_address)
                    return False
                if reg_id_mismatch:
                    self._deps.logger.debug(
                        "retry request rejected: offline retry reg id mismatch",
                        {
                            "id": request.stanza_id,
                            "originalMsgId": request.original_msg_id,
                            "requester": requester_jid,
                            "remoteRetryCount": request.retry_count,
                            **_remote_retry_reason_log_fields(request.retry_reason),
                        },
                    )
                    await self._deps.session_store.delete_session(requester_address)
                    return False
            elif reg_id_mismatch:
                await self._deps.session_store.delete_session(requester_address)
            await self._deps.signal_protocol.establish_outgoing_session(
                requester_address,
                SignalPreKeyBundle(
                    reg_id=request.reg_id,
                    identity=bytes(bundle.identity),
                    signed_key=SignalPreKeyBundleSignedKey(
                        id=bundle.skey.id,
                        public_key=bytes(bundle.skey.public_key),
                        signature=bytes(bundle.skey.signature or b""),
                    ),
                    one_time_key=(
                        SignalPreKeyBundleOneTimeKey(
                            id=bundle.key.id,
                            public_key=bytes(bundle.key.public_key),
                        )
                        if bundle.key is not None
                        else None
                    ),
                ),
                reuse_existing=True,
            )
            return await self._apply_session_base_key_policy(
                request,
                requester_jid,
                requester_address,
                requester_normalized_device_jid,
            )
        session_still_exists = current_session is not None and not reg_id_mismatch
        if session_still_exists:
            return await self._apply_session_base_key_policy(
                request,
                requester_jid,
                requester_address,
                requester_normalized_device_jid,
            )
        fetched = await self._fetch_missing_pre_keys_session(
            requester_jid,
            requester_address,
            requester_normalized_device_jid,
            request.reg_id,
        )
        if fetched is None:
            return False
        await self._deps.signal_protocol.establish_outgoing_session(
            requester_address, fetched
        )
        return await self._apply_session_base_key_policy(
            request, requester_jid, requester_address, requester_normalized_device_jid
        )

    async def _apply_session_base_key_policy(
        self,
        request: WaParsedRetryRequest,
        requester_jid: str,
        requester_address: SignalAddress,
        requester_normalized_device_jid: str,
    ) -> bool:
        if request.retry_count < 2:
            return True
        current_session = await self._deps.session_store.get_session(requester_address)
        session_base_key = (
            current_session.alice_base_key if current_session is not None else None
        )
        if not session_base_key:
            return True
        ttl_ms = await self._get_retry_ttl_ms()
        expires_at_ms = _now_ms() + ttl_ms
        if request.retry_count == 2:
            self._set_retry_session_base_key(
                request.original_msg_id,
                requester_normalized_device_jid,
                bytes(session_base_key),
                expires_at_ms,
            )
            return True
        saved = self._get_retry_session_base_key(
            request.original_msg_id, requester_normalized_device_jid
        )
        if saved is None or not uint8_equal(saved.base_key, bytes(session_base_key)):
            return True
        await self._deps.session_store.delete_session(requester_address)
        self._deps.logger.debug(
            "retry request forcing session refresh due to repeated base key",
            {
                "id": request.stanza_id,
                "originalMsgId": request.original_msg_id,
                "requester": requester_jid,
                "remoteRetryCount": request.retry_count,
                **_remote_retry_reason_log_fields(request.retry_reason),
            },
        )
        fetched = await self._fetch_missing_pre_keys_session(
            requester_jid,
            requester_address,
            requester_normalized_device_jid,
            request.reg_id,
        )
        if fetched is None:
            return False
        await self._deps.signal_protocol.establish_outgoing_session(
            requester_address, fetched
        )
        return True

    async def _mark_retry_requester_sender_key_as_stale(
        self,
        request: WaParsedRetryRequest,
        requester_jid: str,
        requester_address: SignalAddress,
    ) -> None:
        if not is_group_or_broadcast_jid(request.sender_jid):
            return
        try:
            deleted = await self._deps.sender_key_store.mark_forget_sender_key(
                request.sender_jid, [requester_address]
            )
            self._deps.logger.debug(
                "marked sender key as stale for group retry requester",
                {
                    "groupJid": request.sender_jid,
                    "requester": requester_jid,
                    "deleted": deleted,
                },
            )
        except Exception as error:
            self._deps.logger.warn(
                "failed to mark sender key as stale for group retry requester",
                {
                    "groupJid": request.sender_jid,
                    "requester": requester_jid,
                    "message": str(to_error(error)),
                },
            )

    async def _fetch_missing_pre_keys_session(
        self,
        requester_jid: str,
        requester_address: SignalAddress,
        requester_normalized_device_jid: str,
        requester_registration_id: int,
    ) -> SignalPreKeyBundle | None:
        try:
            missing_pre_keys = self._deps.signal_missing_pre_keys_sync
            results = await missing_pre_keys.fetch_missing_pre_keys(
                [
                    MissingPreKeysFetchTarget(
                        user_jid=f"{requester_address.user}@{requester_address.server}",
                        devices=(
                            MissingPreKeysDeviceTarget(
                                device_id=requester_address.device,
                                registration_id=requester_registration_id,
                            ),
                        ),
                    )
                ]
            )
            first = results[0] if results else None
            if first is None or isinstance(first, SignalMissingPreKeysUserError):
                self._deps.logger.debug(
                    "missing prekeys fetch returned user error",
                    {
                        "requester": requester_jid,
                        "errorText": first.error_text
                        if isinstance(first, SignalMissingPreKeysUserError)
                        else "unknown",
                    },
                )
                return None
            matched = next(
                (
                    device
                    for device in first.devices
                    if normalize_device_jid(device.device_jid)
                    == requester_normalized_device_jid
                ),
                None,
            )
            if matched is None:
                self._deps.logger.debug(
                    "missing prekeys fetch did not return requested device",
                    {
                        "requester": requester_jid,
                        "devices": len(first.devices),
                    },
                )
                return None
            return cast("SignalPreKeyBundle", matched.bundle)
        except Exception as error:
            self._deps.logger.debug(
                "failed to fetch missing prekeys for retry requester",
                {"requester": requester_jid, "message": str(to_error(error))},
            )
            return None

    async def _authorize_retry_request(
        self,
        request: WaParsedRetryRequest,
        outbound: WaRetryOutboundMessageRecord,
        requester_jid: str,
        requester_address: SignalAddress,
        requester_normalized_device_jid: str,
    ) -> RetryAuthorization:
        if outbound.state == "ineligible":
            return RetryAuthorization(
                authorized=False, reason=f"state_{outbound.state}"
            )
        requester_status = None
        try:
            status_fn = self._deps.retry_store.get_outbound_requester_status
            requester_status = await status_fn(
                outbound.message_id, to_user_jid(requester_normalized_device_jid)
            )
        except Exception as error:
            self._deps.logger.warn(
                "failed to resolve outbound requester status from retry store",
                {
                    "id": request.stanza_id,
                    "originalMsgId": request.original_msg_id,
                    "requester": requester_jid,
                    "message": str(to_error(error)),
                },
            )
        if requester_status is not None:
            if not requester_status.eligible:
                return RetryAuthorization(
                    authorized=False, reason="requester_device_not_eligible"
                )
            if requester_status.delivered:
                return RetryAuthorization(
                    authorized=False, reason="requester_already_delivered"
                )
        is_group_outbound = is_group_or_broadcast_jid(outbound.to_jid)
        if not is_group_outbound and outbound.state in ("read", "played"):
            return RetryAuthorization(
                authorized=False, reason=f"state_{outbound.state}"
            )
        if requester_status is None:
            requester_authorized = await self._is_requester_authorized_device(
                requester_jid, requester_address, requester_normalized_device_jid
            )
            if not requester_authorized:
                return RetryAuthorization(
                    authorized=False, reason="requester_device_not_authorized"
                )
        return RetryAuthorization(authorized=True)

    async def _is_requester_authorized_device(
        self,
        requester_jid: str,
        requester_address: SignalAddress,
        requester_normalized_device_jid: str,
    ) -> bool:
        try:
            requester_user = f"{requester_address.user}@{requester_address.server}"
            if requester_normalized_device_jid == normalize_device_jid(requester_user):
                return True
            synced = await self._deps.signal_device_sync.sync_device_list(
                [requester_user]
            )
            target = next(
                (entry for entry in synced if entry.jid == requester_user), None
            )
            if target is None:
                return False
            for device_jid in target.device_jids:
                if normalize_device_jid(device_jid) == requester_normalized_device_jid:
                    return True
            return False
        except Exception as error:
            self._deps.logger.warn(
                "retry authorization failed while syncing requester device list",
                {"requester": requester_jid, "message": str(to_error(error))},
            )
            return False

    def _map_outbound_state_from_receipt_type(
        self, receipt_type: str | None
    ) -> WaRetryOutboundState | None:
        if receipt_type == WA_MESSAGE_TYPES["RECEIPT_TYPE_READ"]:
            return "read"
        if receipt_type == WA_MESSAGE_TYPES["RECEIPT_TYPE_PLAYED"]:
            return "played"
        if (
            receipt_type is None
            or receipt_type == ""
            or receipt_type == WA_MESSAGE_TYPES["RECEIPT_TYPE_DELIVERY"]
            or receipt_type == WA_MESSAGE_TYPES["RECEIPT_TYPE_SENDER"]
            or receipt_type == WA_MESSAGE_TYPES["RECEIPT_TYPE_INACTIVE"]
            or receipt_type == WA_MESSAGE_TYPES["RECEIPT_TYPE_PEER"]
        ):
            return "delivered"
        return None

    async def _send_retry_ack_safe(self, receipt_node: BinaryNode) -> None:
        if not receipt_node.attrs.get("id") or not receipt_node.attrs.get("from"):
            self._deps.logger.warn(
                "retry ack skipped: missing receipt id/from",
                {
                    "hasId": receipt_node.attrs.get("id") is not None,
                    "hasFrom": receipt_node.attrs.get("from") is not None,
                    "participant": receipt_node.attrs.get("participant"),
                    "type": receipt_node.attrs.get("type"),
                },
            )
            return
        try:
            await self._deps.send_node(_build_retry_ack_node(receipt_node))
        except Exception as error:
            self._deps.logger.warn(
                "failed to send retry ack",
                {
                    "id": receipt_node.attrs.get("id"),
                    "from": receipt_node.attrs.get("from"),
                    "participant": receipt_node.attrs.get("participant"),
                    "message": str(to_error(error)),
                },
            )

    async def _maybe_cleanup_retry_store(self, now_ms: int) -> None:
        if now_ms < self._next_retry_cleanup_at_ms:
            return
        self._next_retry_cleanup_at_ms = now_ms + _RETRY_CLEANUP_INTERVAL_MS
        self._cleanup_retry_session_base_keys(now_ms)
        try:
            await self._deps.retry_store.cleanup_expired(now_ms)
        except Exception as error:
            self._deps.logger.warn(
                "retry store cleanup failed", {"message": str(to_error(error))}
            )

    def _retry_session_base_key_map_key(
        self, original_msg_id: str, requester_normalized_device_jid: str
    ) -> str:
        return f"{original_msg_id}|{requester_normalized_device_jid}"

    def _set_retry_session_base_key(
        self,
        original_msg_id: str,
        requester_normalized_device_jid: str,
        base_key: bytes,
        expires_at_ms: int,
    ) -> None:
        set_bounded_map_entry(
            self._retry_session_base_keys,
            self._retry_session_base_key_map_key(
                original_msg_id, requester_normalized_device_jid
            ),
            RetrySessionBaseKeySnapshot(
                base_key=bytes(base_key), expires_at_ms=expires_at_ms
            ),
            _RETRY_SESSION_BASE_KEY_CACHE_MAX_ENTRIES,
        )

    def _get_retry_session_base_key(
        self, original_msg_id: str, requester_normalized_device_jid: str
    ) -> RetrySessionBaseKeySnapshot | None:
        key = self._retry_session_base_key_map_key(
            original_msg_id, requester_normalized_device_jid
        )
        entry = self._retry_session_base_keys.get(key)
        if entry is None:
            return None
        if entry.expires_at_ms <= _now_ms():
            del self._retry_session_base_keys[key]
            return None
        return entry

    def _cleanup_retry_session_base_keys(self, now_ms: int) -> None:
        for key, entry in list(self._retry_session_base_keys.items()):
            if entry.expires_at_ms <= now_ms:
                del self._retry_session_base_keys[key]

    def _is_sender_from_own_account(
        self, context: WaRetryDecryptFailureContext
    ) -> bool:
        sender_user = parse_signal_address_from_jid(
            context.participant or context.sender_jid
        ).user
        credentials = self._deps.get_current_credentials()
        me_lid = credentials.me_lid if credentials else None
        if me_lid:
            try:
                if parse_signal_address_from_jid(me_lid).user == sender_user:
                    return True
            except ValueError:
                pass
        me_jid = credentials.me_jid if credentials else None
        if not me_jid:
            return False
        try:
            return parse_signal_address_from_jid(me_jid).user == sender_user
        except ValueError:
            return False

    def on_unavailable_message(self, context: WaRetryDecryptFailureContext) -> bool:
        """Queue a placeholder resend for a server-delivered ``<unavailable/>``."""
        return self._enqueue_placeholder_resend(context)

    def _get_placeholder_resend_max_age_seconds(self) -> float:
        days = (
            _try_as_number(
                self._deps.get_ab_prop_number(
                    "placeholder_message_resend_maximum_days_limit"
                )
            )
            if self._deps.get_ab_prop_number is not None
            else None
        )
        window_days = (
            days
            if days is not None and days > 0
            else _PLACEHOLDER_RESEND_FALLBACK_MAX_AGE_DAYS
        )
        return window_days * _DAY_SECONDS

    def _build_placeholder_resend_key(
        self, context: WaRetryDecryptFailureContext
    ) -> PlaceholderResendQueueItem:
        from_me = self._is_sender_from_own_account(context)
        is_group_or_broadcast = is_group_or_broadcast_jid(context.sender_jid)
        chat_jid = (
            (context.message_node.attrs.get("recipient") or context.sender_jid)
            if from_me and not is_group_or_broadcast
            else context.sender_jid
        )
        participant: str | None = None
        if not from_me and is_group_or_broadcast and context.participant:
            participant = to_user_jid(context.participant)
        return PlaceholderResendQueueItem(
            remote_jid=to_user_jid(chat_jid),
            id=context.stanza_id,
            from_me=from_me,
            participant=participant,
        )

    def _enqueue_placeholder_resend(
        self, context: WaRetryDecryptFailureContext
    ) -> bool:
        peer_data = self._deps.peer_data_operation
        emit = self._deps.emit_incoming_message
        if peer_data is None or emit is None:
            return False
        if self._deps.is_mobile_primary is not None and self._deps.is_mobile_primary():
            return False
        skip_subtype = resolve_placeholder_resend_skip_subtype(context.message_node)
        if skip_subtype is not None:
            self._deps.logger.trace(
                "placeholder resend skipped: unrecoverable placeholder",
                {"id": context.stanza_id, "subtype": skip_subtype},
            )
            return False
        timestamp_seconds: float | None = None
        if context.t:
            try:
                timestamp_seconds = float(context.t)
            except ValueError:
                timestamp_seconds = None
        if timestamp_seconds is not None and timestamp_seconds == timestamp_seconds:
            age_seconds = _now_seconds() - timestamp_seconds
            if age_seconds > self._get_placeholder_resend_max_age_seconds():
                return False
        if context.stanza_id in self._placeholder_in_flight:
            return True
        if len(self._placeholder_in_flight) >= _PLACEHOLDER_RESEND_IN_FLIGHT_MAX:
            self._deps.logger.warn(
                "placeholder resend: in-flight set saturated, dropping enqueue",
                {
                    "id": context.stanza_id,
                    "maxInFlight": _PLACEHOLDER_RESEND_IN_FLIGHT_MAX,
                },
            )
            return False
        self._placeholder_in_flight.add(context.stanza_id)
        self._placeholder_queue.append(self._build_placeholder_resend_key(context))
        if self._placeholder_timer is None:
            loop = asyncio.get_running_loop()
            self._placeholder_timer = loop.call_later(
                _PLACEHOLDER_RESEND_DEBOUNCE_SECONDS, self._on_placeholder_timer
            )
        return True

    def _on_placeholder_timer(self) -> None:
        self._placeholder_timer = None
        task = asyncio.ensure_future(self._flush_placeholder_batch())

        def _log_failure(done: asyncio.Task[None]) -> None:
            try:
                done.result()
            except Exception as error:
                self._deps.logger.warn(
                    "placeholder resend: background flush failed",
                    {"message": str(to_error(error))},
                )

        task.add_done_callback(_log_failure)

    async def _flush_placeholder_batch(self) -> None:
        peer_data_operation = self._deps.peer_data_operation
        emit_incoming_message = self._deps.emit_incoming_message
        if peer_data_operation is None or emit_incoming_message is None:
            self._placeholder_queue = []
            self._placeholder_in_flight.clear()
            return
        me_jid = None
        credentials = self._deps.get_current_credentials()
        if credentials is not None:
            me_jid = credentials.me_jid
        while self._placeholder_queue:
            batch = self._placeholder_queue[:_PLACEHOLDER_RESEND_BATCH_SIZE]
            del self._placeholder_queue[:_PLACEHOLDER_RESEND_BATCH_SIZE]
            try:
                results = await peer_data_operation.request(
                    _PLACEHOLDER_MESSAGE_RESEND_REQUEST_TYPE,
                    {
                        "placeholderMessageResendRequest": [
                            {
                                "messageKey": {
                                    "remoteJid": item.remote_jid,
                                    "id": item.id,
                                    "fromMe": item.from_me,
                                    **(
                                        {"participant": item.participant}
                                        if item.participant is not None
                                        else {}
                                    ),
                                }
                            }
                            for item in batch
                        ]
                    },
                    _PLACEHOLDER_RESEND_TIMEOUT_MS,
                )
                for result in results:
                    response = result.get("placeholderMessageResendResponse")
                    raw_bytes = (
                        response.get("webMessageInfoBytes")
                        if isinstance(response, dict)
                        else None
                    )
                    if raw_bytes is None:
                        continue
                    try:
                        if isinstance(raw_bytes, str):
                            raw_bytes = base64.b64decode(raw_bytes)
                        recovered = WAProto_pb2.WebMessageInfo.FromString(
                            bytes(raw_bytes)
                        )
                        emit_incoming_message(
                            build_recovered_incoming_event(
                                proto_message_to_dict(recovered), me_jid
                            )
                        )
                    except Exception as error:
                        self._deps.logger.warn(
                            "placeholder resend: failed to decode WebMessageInfo",
                            {"message": str(to_error(error))},
                        )
            except Exception as error:
                self._deps.logger.warn(
                    "placeholder resend: request failed",
                    {
                        "batchSize": len(batch),
                        "message": str(to_error(error)),
                    },
                )
            finally:
                for item in batch:
                    self._placeholder_in_flight.discard(item.id)


def _coerce_outbound_record(raw: Any) -> WaRetryOutboundMessageRecord:
    """Coerce a store outbound record to :class:`WaRetryOutboundMessageRecord`."""
    if isinstance(raw, WaRetryOutboundMessageRecord):
        return raw
    if isinstance(raw, dict):
        eligible = raw.get("eligibleRequesterDeviceJids")
        delivered = raw.get("deliveredRequesterDeviceJids")
        return WaRetryOutboundMessageRecord(
            message_id=raw["messageId"],
            to_jid=raw["toJid"],
            replay_mode=raw["replayMode"],
            replay_payload=raw.get("replayPayload"),
            state=raw["state"],
            updated_at_ms=raw.get("updatedAtMs", 0),
            expires_at_ms=raw.get("expiresAtMs", 0),
            eligible_requester_device_jids=(
                tuple(eligible) if eligible is not None else None
            ),
            delivered_requester_device_jids=(
                tuple(delivered) if delivered is not None else None
            ),
        )
    return WaRetryOutboundMessageRecord(
        message_id=raw.message_id,
        to_jid=raw.to_jid,
        replay_mode=raw.replay_mode,
        replay_payload=raw.replay_payload,
        state=raw.state,
        updated_at_ms=raw.updated_at_ms,
        expires_at_ms=raw.expires_at_ms,
        eligible_requester_device_jids=getattr(
            raw, "eligible_requester_device_jids", None
        ),
        delivered_requester_device_jids=getattr(
            raw, "delivered_requester_device_jids", None
        ),
    )
