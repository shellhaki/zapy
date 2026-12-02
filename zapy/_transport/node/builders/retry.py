"""Retry-receipt builders (mirrors ``src/transport/node/builders/retry.ts``).

TEMPORARY (sibling layer not yet ported): the ``<receipt type=retry>``
envelope below mirrors the ``retry_custom`` branch of ``buildReceiptNode``
in ``src/transport/node/builders/global.ts`` verbatim. It delegates to
``zapy._transport.node.builders.global_`` once that ports the branch; the
call sites already match the canonical shape.
"""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._signal.api.constants import SIGNAL_KEY_BUNDLE_TYPE_BYTES
from zapy._transport.types import BinaryNode
from zapy._util.bytes import int_to_bytes

# Verbatim ``src/retry/constants.ts``.
RETRY_RECEIPT_VERSION: str = "1"

# Verbatim ``src/protocol/message.ts`` (same TEMPORARY pattern as
# ``zapy._message.primitives.ack``); moves to ``zapy._protocol`` once it lands.
_RECEIPT_TAG = "receipt"
_RETRY_TYPE = "retry"


@dataclass(frozen=True, slots=True)
class RetryKey:
    """One ``<key>`` / ``<skey>`` entry of the retry ``<keys>`` section."""

    id: int
    public_key: bytes
    signature: bytes | None = None


@dataclass(frozen=True, slots=True)
class RetryKeyBundle:
    """Key bundle carried in a retry receipt (mirrors ``WaRetryKeyBundle``)."""

    identity: bytes
    skey: RetryKey
    key: RetryKey | None = None
    device_identity: bytes | None = None


@dataclass(frozen=True, slots=True)
class RetryReceiptNodeInput:
    """Inputs for :func:`build_retry_receipt_node`."""

    stanza_id: str
    to: str
    original_msg_id: str
    retry_count: int
    t: str
    registration_id: int
    participant: str | None = None
    recipient: str | None = None
    error: int | None = None
    category_peer: bool = False
    keys: RetryKeyBundle | None = None


def _build_retry_keys_node(keys: RetryKeyBundle) -> BinaryNode:
    """Build the ``<keys>`` section of a retry receipt."""
    content: list[BinaryNode] = [
        BinaryNode(
            tag=WA_NODE_TAGS["TYPE"],
            attrs={},
            content=SIGNAL_KEY_BUNDLE_TYPE_BYTES,
        ),
        BinaryNode(tag=WA_NODE_TAGS["IDENTITY"], attrs={}, content=keys.identity),
        BinaryNode(
            tag=WA_NODE_TAGS["SKEY"],
            attrs={},
            content=[
                BinaryNode(
                    tag=WA_NODE_TAGS["ID"],
                    attrs={},
                    content=int_to_bytes(3, keys.skey.id),
                ),
                BinaryNode(
                    tag=WA_NODE_TAGS["VALUE"],
                    attrs={},
                    content=keys.skey.public_key,
                ),
                BinaryNode(
                    tag=WA_NODE_TAGS["SIGNATURE"],
                    attrs={},
                    content=keys.skey.signature or b"",
                ),
            ],
        ),
    ]
    if keys.key is not None:
        content.append(
            BinaryNode(
                tag=WA_NODE_TAGS["KEY"],
                attrs={},
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["ID"],
                        attrs={},
                        content=int_to_bytes(3, keys.key.id),
                    ),
                    BinaryNode(
                        tag=WA_NODE_TAGS["VALUE"],
                        attrs={},
                        content=keys.key.public_key,
                    ),
                ],
            )
        )
    if keys.device_identity is not None:
        content.append(
            BinaryNode(
                tag=WA_NODE_TAGS["DEVICE_IDENTITY"],
                attrs={},
                content=keys.device_identity,
            )
        )
    return BinaryNode(tag="keys", attrs={}, content=content)


def build_retry_receipt_node(input: RetryReceiptNodeInput) -> BinaryNode:
    """Build the ``<receipt type=retry>`` node asking for a re-send."""
    retry_attrs: dict[str, str] = {
        "v": RETRY_RECEIPT_VERSION,
        "count": str(input.retry_count),
        "id": input.original_msg_id,
        "t": input.t,
        "error": str(input.error if input.error is not None else 0),
    }
    content: list[BinaryNode] = [
        BinaryNode(tag="retry", attrs=retry_attrs),
        BinaryNode(
            tag=WA_NODE_TAGS["REGISTRATION"],
            attrs={},
            content=int_to_bytes(4, input.registration_id),
        ),
    ]
    if input.keys is not None:
        content.append(_build_retry_keys_node(input.keys))
    # Mirrors the ``retry_custom`` branch of ``buildReceiptNode``.
    attrs: dict[str, str] = {
        "id": input.stanza_id,
        "to": input.to,
        "type": _RETRY_TYPE,
    }
    if input.participant:
        attrs["participant"] = input.participant
    if input.recipient:
        attrs["recipient"] = input.recipient
    if input.category_peer:
        attrs["category"] = "peer"
    return BinaryNode(tag=_RECEIPT_TAG, attrs=attrs, content=content)
