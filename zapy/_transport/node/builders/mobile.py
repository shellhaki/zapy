"""Primary-side mobile pairing builders (mirrors ``builders/mobile.ts``).

The primary declares client props and publishes the key-index list through
these stanzas. Decoding the protobuf payload needs the generated bindings;
callers pass the encoded ``client_props`` bytes through unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass

from zapy._proto import WAProto_pb2
from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode


@dataclass(frozen=True, slots=True)
class ClientPairingProps:
    """``ClientPairingProps`` the primary declares in ``<client-props>``."""

    is_chat_db_lid_migrated: bool = False
    is_syncd_pure_lid_session: bool = False
    is_syncd_snapshot_recovery_enabled: bool = False


@dataclass(frozen=True, slots=True)
class PairDevicePem:
    """Optional PEM envelope for the pair-device IQ."""

    aes_gcm_key_bytes: bytes = b""
    ttl_seconds: int = 0


@dataclass(frozen=True, slots=True)
class PairDeviceIqInput:
    """Primary's ``<pair-device>`` IQ: ref, keys, identity, and options."""

    ref: str = ""
    companion_noise_public_key: bytes = b""
    device_identity_bytes: bytes = b""
    key_index_list_bytes: bytes = b""
    key_index_list_timestamp_seconds: int = 0
    client_props: ClientPairingProps | None = None
    pem: PairDevicePem | None = None


def _encode_client_pairing_props(props: ClientPairingProps) -> bytes:
    message = WAProto_pb2.ClientPairingProps(
        isChatDbLidMigrated=props.is_chat_db_lid_migrated,
        isSyncdPureLidSession=props.is_syncd_pure_lid_session,
        isSyncdSnapshotRecoveryEnabled=props.is_syncd_snapshot_recovery_enabled,
    )
    return bytes(message.SerializeToString())


def build_pair_device_iq(input: PairDeviceIqInput) -> BinaryNode:
    """Build the primary's ``<iq type=set xmlns=md><pair-device>`` stanza."""
    children: list[BinaryNode] = [
        BinaryNode(tag=WA_NODE_TAGS["REF"], attrs={}, content=input.ref),
        BinaryNode(
            tag=WA_NODE_TAGS["PUB_KEY"],
            attrs={},
            content=bytes(input.companion_noise_public_key),
        ),
        BinaryNode(
            tag=WA_NODE_TAGS["DEVICE_IDENTITY"],
            attrs={},
            content=bytes(input.device_identity_bytes),
        ),
        BinaryNode(
            tag=WA_NODE_TAGS["KEY_INDEX_LIST"],
            attrs={"ts": str(input.key_index_list_timestamp_seconds)},
            content=bytes(input.key_index_list_bytes),
        ),
    ]
    if input.client_props is not None:
        children.append(
            BinaryNode(
                tag=WA_NODE_TAGS["CLIENT_PROPS"],
                attrs={},
                content=_encode_client_pairing_props(input.client_props),
            )
        )
    if input.pem is not None:
        children.append(
            BinaryNode(
                tag=WA_NODE_TAGS["PEM"],
                attrs={"version": "1", "algorithm": "rsa2048"},
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["PEM"],
                        attrs={},
                        content=bytes(input.pem.aes_gcm_key_bytes),
                    ),
                    BinaryNode(
                        tag=WA_NODE_TAGS["TTL"],
                        attrs={"ts_s": str(input.pem.ttl_seconds)},
                    ),
                    BinaryNode(tag=WA_NODE_TAGS["KEY_ID"], attrs={}, content="1"),
                ],
            )
        )
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["MD"],
        [BinaryNode(tag=WA_NODE_TAGS["PAIR_DEVICE"], attrs={}, content=children)],
    )


@dataclass(frozen=True, slots=True)
class KeyIndexListPublishInput:
    """Standalone key-index-list publish from the primary."""

    key_index_list_bytes: bytes = b""
    timestamp_seconds: int = 0


def build_key_index_list_publish_iq(input: KeyIndexListPublishInput) -> BinaryNode:
    """Build the primary's key-index-list publish IQ."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["MD"],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["KEY_INDEX_LIST"],
                attrs={"ts": str(input.timestamp_seconds)},
                content=bytes(input.key_index_list_bytes),
            )
        ],
    )


def build_remove_companion_device_primary_iq(
    device_jid: str, reason: str
) -> BinaryNode:
    """Build the primary-side IQ unlinking one companion device."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["MD"],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["REMOVE_COMPANION_DEVICE"],
                attrs={"jid": device_jid, "reason": reason},
            )
        ],
    )


def build_remove_all_companion_devices_iq(
    reason: str, exclude_hosted_companion: bool = False
) -> BinaryNode:
    """Build the primary-side IQ unlinking every companion (``all``).

    Mirrors the phone's "log out all companion devices".
    ``exclude_hosted_companion`` spares companions this account hosts.
    """
    attrs: dict[str, str] = {"all": "true", "reason": reason}
    if exclude_hosted_companion:
        attrs["exclude_hosted_companion"] = "true"
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["MD"],
        [BinaryNode(tag=WA_NODE_TAGS["REMOVE_COMPANION_DEVICE"], attrs=attrs)],
    )


@dataclass(frozen=True, slots=True)
class PrimaryHelloInput:
    """Link-code handshake: wrapped ephemeral, identity pub, pairing ref."""

    ref: str = ""
    wrapped_primary_ephemeral_pub: bytes = b""
    primary_identity_pub: bytes = b""


def build_primary_hello_iq(input: PrimaryHelloInput) -> BinaryNode:
    """Build the primary's ``primary_hello`` link-code IQ."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["MD"],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["LINK_CODE_COMPANION_REG"],
                attrs={"stage": "primary_hello"},
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS[
                            "LINK_CODE_PAIRING_WRAPPED_PRIMARY_EPHEMERAL_PUB"
                        ],
                        attrs={},
                        content=bytes(input.wrapped_primary_ephemeral_pub),
                    ),
                    BinaryNode(
                        tag=WA_NODE_TAGS["PRIMARY_IDENTITY_PUB"],
                        attrs={},
                        content=bytes(input.primary_identity_pub),
                    ),
                    BinaryNode(
                        tag=WA_NODE_TAGS["LINK_CODE_PAIRING_REF"],
                        attrs={},
                        content=input.ref,
                    ),
                ],
            )
        ],
    )


__all__ = [
    "ClientPairingProps",
    "KeyIndexListPublishInput",
    "PairDeviceIqInput",
    "PairDevicePem",
    "PrimaryHelloInput",
    "build_key_index_list_publish_iq",
    "build_pair_device_iq",
    "build_primary_hello_iq",
    "build_remove_all_companion_devices_iq",
    "build_remove_companion_device_primary_iq",
]
