"""Pre-key upload/fetch IQ builders (mirrors ``src/signal/api/prekeys.ts``).

The oracle re-exports these from ``src/transport/node/builders/prekeys.ts``;
that builder module is not ported yet, so the three builders live here
verbatim until the sibling lands them.
"""

from __future__ import annotations

from dataclasses import dataclass

from zapy._crypto.core.keys import to_raw_pub_key
from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._signal.api.constants import SIGNAL_KEY_BUNDLE_TYPE_BYTES
from zapy._signal.types import PreKeyRecord, RegistrationInfo, SignedPreKeyRecord
from zapy._transport.node.query import build_iq_node, parse_iq_error
from zapy._transport.types import BinaryNode
from zapy._util.bytes import int_to_bytes


@dataclass(frozen=True, slots=True)
class PreKeyUploadFailure:
    """Numeric error code and text from a failed ``prekey`` upload IQ."""

    error_text: str
    error_code: int | None = None


@dataclass(frozen=True, slots=True)
class MissingPreKeysDeviceTarget:
    """One ``(device, registration id)`` pair inside a fetch target."""

    device_id: int
    registration_id: int


@dataclass(frozen=True, slots=True)
class MissingPreKeysFetchTarget:
    """One ``(user, devices)`` entry of a ``key_fetch`` request."""

    user_jid: str
    devices: tuple[MissingPreKeysDeviceTarget, ...]
    reason_identity: bool = False


def _build_signed_pre_key_node(signed_pre_key: SignedPreKeyRecord) -> BinaryNode:
    """``<skey><id/><value/><signature/></skey>`` for uploads and rotation."""
    return BinaryNode(
        tag=WA_NODE_TAGS["SKEY"],
        attrs={},
        content=[
            BinaryNode(
                tag=WA_NODE_TAGS["ID"],
                attrs={},
                content=int_to_bytes(3, signed_pre_key.key_id),
            ),
            BinaryNode(
                tag=WA_NODE_TAGS["VALUE"],
                attrs={},
                content=to_raw_pub_key(signed_pre_key.key_pair.pub_key),
            ),
            BinaryNode(
                tag=WA_NODE_TAGS["SIGNATURE"],
                attrs={},
                content=signed_pre_key.signature,
            ),
        ],
    )


def build_pre_key_upload_iq(
    registration_info: RegistrationInfo,
    signed_pre_key: SignedPreKeyRecord,
    pre_keys: list[PreKeyRecord] | tuple[PreKeyRecord, ...],
) -> BinaryNode:
    """Upload IQ: identity, registration, type, one-time pre-keys, signed key."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["SIGNAL"],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["IDENTITY"],
                attrs={},
                content=to_raw_pub_key(registration_info.identity_key_pair.pub_key),
            ),
            BinaryNode(
                tag=WA_NODE_TAGS["REGISTRATION"],
                attrs={},
                content=int_to_bytes(4, registration_info.registration_id),
            ),
            BinaryNode(
                tag=WA_NODE_TAGS["TYPE"],
                attrs={},
                content=SIGNAL_KEY_BUNDLE_TYPE_BYTES,
            ),
            BinaryNode(
                tag=WA_NODE_TAGS["LIST"],
                attrs={},
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["KEY"],
                        attrs={},
                        content=[
                            BinaryNode(
                                tag=WA_NODE_TAGS["ID"],
                                attrs={},
                                content=int_to_bytes(3, record.key_id),
                            ),
                            BinaryNode(
                                tag=WA_NODE_TAGS["VALUE"],
                                attrs={},
                                content=to_raw_pub_key(record.key_pair.pub_key),
                            ),
                        ],
                    )
                    for record in pre_keys
                ],
            ),
            _build_signed_pre_key_node(signed_pre_key),
        ],
    )


def build_signed_pre_key_rotate_iq(signed_pre_key: SignedPreKeyRecord) -> BinaryNode:
    """``<iq type=set>`` carrying a fresh signed pre-key inside ``<rotate>``."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["SIGNAL"],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["ROTATE"],
                attrs={},
                content=[_build_signed_pre_key_node(signed_pre_key)],
            )
        ],
    )


def build_missing_pre_keys_fetch_iq(
    users: list[MissingPreKeysFetchTarget] | tuple[MissingPreKeysFetchTarget, ...],
) -> BinaryNode:
    """``<iq type=get>`` fetching bundles for ``(user, device, reg id)`` triples."""
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["SIGNAL"],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["KEY_FETCH"],
                attrs={},
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["USER"],
                        attrs=(
                            {"jid": user.user_jid, "reason": "identity"}
                            if user.reason_identity
                            else {"jid": user.user_jid}
                        ),
                        content=[
                            BinaryNode(
                                tag=WA_NODE_TAGS["DEVICE"],
                                attrs={"id": str(device.device_id)},
                                content=[
                                    BinaryNode(
                                        tag=WA_NODE_TAGS["REGISTRATION"],
                                        attrs={},
                                        content=int_to_bytes(4, device.registration_id),
                                    )
                                ],
                            )
                            for device in user.devices
                        ],
                    )
                    for user in users
                ],
            )
        ],
    )


def parse_pre_key_upload_failure(node: BinaryNode) -> PreKeyUploadFailure:
    """Extract the numeric error code and text from a failed upload response."""
    error = parse_iq_error(node)
    numeric_code = error.get("numericCode")
    return PreKeyUploadFailure(
        error_text=str(error.get("text", "unknown")),
        error_code=numeric_code if isinstance(numeric_code, int) else None,
    )
