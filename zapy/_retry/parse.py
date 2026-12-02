"""Retry receipt parsing (mirrors ``src/retry/parse.ts``)."""

from __future__ import annotations

from zapy._protocol import jid as _jid
from zapy._protocol.message import WA_MESSAGE_TAGS, WA_MESSAGE_TYPES
from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._retry.types import (
    WaParsedRetryRequest,
    WaRetryKey,
    WaRetryKeyBundle,
    WaRetryOutboundState,
)
from zapy._signal.api.codec import (
    decode_exact_length,
    parse_signal_key_bundle_from_node,
    parse_uint,
)
from zapy._signal.api.constants import SIGNAL_REGISTRATION_ID_LENGTH
from zapy._transport.node.helpers import find_node_children_by_tags
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int

_RETRY_STATE_RANK: dict[str, int] = {
    "pending": 0,
    "delivered": 1,
    "read": 2,
    "played": 3,
    "ineligible": 4,
}


def _parse_retry_key_bundle(node: BinaryNode | None) -> WaRetryKeyBundle | None:
    if node is None:
        return None
    parsed = parse_signal_key_bundle_from_node(node, "retry.keys")
    return WaRetryKeyBundle(
        identity=parsed.identity,
        skey=WaRetryKey(
            id=parsed.signed_key.id,
            public_key=parsed.signed_key.public_key,
            signature=parsed.signed_key.signature,
        ),
        device_identity=parsed.device_identity,
        key=WaRetryKey(
            id=parsed.one_time_key.id,
            public_key=parsed.one_time_key.public_key,
        )
        if parsed.one_time_key is not None
        else None,
    )


def parse_retry_receipt_request(
    node: BinaryNode, *, expected_to_jids: list[str] | None = None
) -> WaParsedRetryRequest | None:
    """Parse an incoming `receipt` retry request; ``None`` when not a retry."""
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
    to_attr = node.attrs.get("to")
    if to_attr and expected_to_jids:
        try:
            normalized_to = _jid.normalize_device_jid(to_attr)
        except ValueError:
            raise ValueError("retry receipt has invalid to attr")
        for expected in expected_to_jids:
            expected = expected.strip()
            if not expected:
                continue
            try:
                if _jid.normalize_device_jid(expected) == normalized_to:
                    break
            except ValueError:
                continue
        else:
            raise ValueError("retry receipt to attr does not match local device")

    retry_node, registration_node, keys_node = find_node_children_by_tags(
        node, ["retry", WA_NODE_TAGS["REGISTRATION"], "keys"]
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
    retry_error = retry_node.attrs.get("error")
    node_error = node.attrs.get("error")
    retry_t = retry_node.attrs.get("t")
    node_t = node.attrs.get("t")
    return WaParsedRetryRequest(
        type=str(receipt_type),
        stanza_id=stanza_id,
        sender_jid=sender_jid,
        offline="offline" in node.attrs,
        is_lid=node.attrs.get("is_lid") == "true",
        original_msg_id=original_msg_id,
        retry_count=parse_optional_int(retry_node.attrs.get("count")) or 0,
        retry_reason=parse_optional_int(
            retry_error if retry_error is not None else node_error
        ),
        t=retry_t if retry_t is not None else node_t,
        reg_id=parse_uint(registration, "retry.registration"),
        participant=node.attrs.get("participant"),
        recipient=node.attrs.get("recipient"),
        key_bundle=_parse_retry_key_bundle(keys_node),
    )


def pick_retry_state_max(
    left: WaRetryOutboundState, right: WaRetryOutboundState
) -> WaRetryOutboundState:
    """Return whichever retry state is more advanced."""
    left_state = str(left)
    right_state = str(right)
    if _RETRY_STATE_RANK[left_state] >= _RETRY_STATE_RANK[right_state]:
        return left
    return right
