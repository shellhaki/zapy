"""Pre-key node builders (mirrors ``builders/prekeys.ts``).

TEMPORARY: key material here is opaque bytes supplied by the signal layer;
only the stanza shapes are owned here. The ``to_raw_pub_key`` helper mirrors
``toRawPubKey`` for the fixed ``type + key`` encoding the oracle uses.
"""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._signal.api.constants import SIGNAL_KEY_BUNDLE_TYPE_BYTES
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode
from zapy._util.bytes import int_to_bytes


def to_raw_pub_key(public_key: bytes | bytearray) -> bytes:
    """Encode ``type(1) + raw(32)`` like ``toRawPubKey`` for pre-key nodes."""
    raw = bytes(public_key)
    if len(raw) == 33 and raw[0] == SIGNAL_KEY_BUNDLE_TYPE_BYTES[0]:
        return raw
    return bytes([SIGNAL_KEY_BUNDLE_TYPE_BYTES[0]]) + raw


@dataclass(frozen=True, slots=True)
class PreKeyRecordInput:
    """One one-time pre-key: numeric id plus raw public key."""

    key_id: int = 0
    public_key: bytes = b""


@dataclass(frozen=True, slots=True)
class SignedPreKeyRecordInput:
    """Signed pre-key: id, raw public key, and the identity signature."""

    key_id: int = 0
    public_key: bytes = b""
    signature: bytes = b""


@dataclass(frozen=True, slots=True)
class RegistrationInfoInput:
    """Identity key pair plus registration id for the upload bundle."""

    identity_public_key: bytes = b""
    registration_id: int = 0


def _build_signed_pre_key_node(signed_pre_key: SignedPreKeyRecordInput) -> BinaryNode:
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
                content=to_raw_pub_key(signed_pre_key.public_key),
            ),
            BinaryNode(
                tag=WA_NODE_TAGS["SIGNATURE"],
                attrs={},
                content=bytes(signed_pre_key.signature),
            ),
        ],
    )


def build_pre_key_upload_iq(
    registration_info: RegistrationInfoInput,
    signed_pre_key: SignedPreKeyRecordInput,
    pre_keys: list[PreKeyRecordInput],
) -> BinaryNode:
    """Build the ``<iq type=set xmlns=encrypt>`` pre-key bundle upload."""
    children: list[BinaryNode] = [
        BinaryNode(
            tag=WA_NODE_TAGS["IDENTITY"],
            attrs={},
            content=to_raw_pub_key(registration_info.identity_public_key),
        ),
        BinaryNode(
            tag=WA_NODE_TAGS["REGISTRATION"],
            attrs={},
            content=int_to_bytes(4, registration_info.registration_id),
        ),
        BinaryNode(
            tag=WA_NODE_TAGS["TYPE"],
            attrs={},
            content=bytes(SIGNAL_KEY_BUNDLE_TYPE_BYTES),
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
                            content=to_raw_pub_key(record.public_key),
                        ),
                    ],
                )
                for record in pre_keys
            ],
        ),
        _build_signed_pre_key_node(signed_pre_key),
    ]
    return build_iq_node(
        WA_IQ_TYPES["SET"], _defaults.HOST_DOMAIN, WA_XMLNS["SIGNAL"], children
    )


def build_signed_pre_key_rotate_iq(
    signed_pre_key: SignedPreKeyRecordInput,
) -> BinaryNode:
    """Build the signed-pre-key ``<rotate>`` IQ."""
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


@dataclass(frozen=True, slots=True)
class MissingPreKeysDeviceTarget:
    """One device whose key bundle the server should return."""

    device_id: int = 0
    registration_id: int = 0


@dataclass(frozen=True, slots=True)
class MissingPreKeysUserTarget:
    """One user (plus devices) missing from the local session store."""

    user_jid: str = ""
    devices: tuple[MissingPreKeysDeviceTarget, ...] = ()
    reason_identity: bool = False


def build_missing_pre_keys_fetch_iq(
    users: list[MissingPreKeysUserTarget],
) -> BinaryNode:
    """Build the ``<key_fetch>`` IQ for users missing key bundles."""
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
                        attrs={
                            "jid": user.user_jid,
                            **({"reason": "identity"} if user.reason_identity else {}),
                        },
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


__all__ = [
    "MissingPreKeysDeviceTarget",
    "MissingPreKeysUserTarget",
    "PreKeyRecordInput",
    "RegistrationInfoInput",
    "SignedPreKeyRecordInput",
    "build_missing_pre_keys_fetch_iq",
    "build_pre_key_upload_iq",
    "build_signed_pre_key_rotate_iq",
    "to_raw_pub_key",
]
