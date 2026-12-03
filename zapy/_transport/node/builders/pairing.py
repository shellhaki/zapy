"""Pairing node builders (full implementation of ``builders/pairing.ts``)."""

from __future__ import annotations

from zapy._protocol import defaults as _defaults
from zapy._protocol.auth import WA_SIGNALING
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._transport.types import BinaryNode
from zapy._util.bytes import ZERO_BYTES


def build_companion_hello_request_node(
    *,
    phone_jid: str,
    should_show_push_notification: bool,
    wrapped_companion_ephemeral_pub: bytes | bytearray,
    companion_server_auth_key_pub: bytes | bytearray,
    companion_platform_id: str,
    companion_platform_display: str,
) -> BinaryNode:
    """``<iq type=set xmlns=md><link_code_companion_reg stage=companion_hello …/>``."""
    return BinaryNode(
        tag=WA_NODE_TAGS["IQ"],
        attrs={
            "to": _defaults.HOST_DOMAIN,
            "type": WA_IQ_TYPES["SET"],
            "xmlns": WA_XMLNS["MD"],
        },
        content=[
            BinaryNode(
                tag=WA_NODE_TAGS["LINK_CODE_COMPANION_REG"],
                attrs={
                    "jid": phone_jid,
                    "stage": WA_SIGNALING["LINK_CODE_STAGE_COMPANION_HELLO"],
                    "should_show_push_notification": "true"
                    if should_show_push_notification
                    else "false",
                },
                content=[
                    BinaryNode(
                        tag="link_code_pairing_wrapped_companion_ephemeral_pub",
                        attrs={},
                        content=bytes(wrapped_companion_ephemeral_pub),
                    ),
                    BinaryNode(
                        tag="companion_server_auth_key_pub",
                        attrs={},
                        content=bytes(companion_server_auth_key_pub),
                    ),
                    BinaryNode(
                        tag="companion_platform_id",
                        attrs={},
                        content=companion_platform_id,
                    ),
                    BinaryNode(
                        tag="companion_platform_display",
                        attrs={},
                        content=companion_platform_display,
                    ),
                    BinaryNode(
                        tag="link_code_pairing_nonce",
                        attrs={},
                        content=bytes(ZERO_BYTES),
                    ),
                ],
            )
        ],
    )


def build_get_country_code_request_node() -> BinaryNode:
    """``<iq type=get xmlns=md><link_code_companion_reg stage=get_country_code/>``."""
    return BinaryNode(
        tag=WA_NODE_TAGS["IQ"],
        attrs={
            "to": _defaults.HOST_DOMAIN,
            "type": WA_IQ_TYPES["GET"],
            "xmlns": WA_XMLNS["MD"],
        },
        content=[
            BinaryNode(
                tag=WA_NODE_TAGS["LINK_CODE_COMPANION_REG"],
                attrs={"stage": WA_SIGNALING["LINK_CODE_STAGE_GET_COUNTRY_CODE"]},
            )
        ],
    )


def build_companion_finish_request_node(
    *,
    phone_jid: str,
    wrapped_key_bundle: bytes | bytearray,
    companion_identity_public: bytes | bytearray,
    ref: bytes | bytearray,
) -> BinaryNode:
    """``<iq type=set xmlns=md><link_code_companion_reg stage=companion_finish …/>``."""
    return BinaryNode(
        tag=WA_NODE_TAGS["IQ"],
        attrs={
            "to": _defaults.HOST_DOMAIN,
            "type": WA_IQ_TYPES["SET"],
            "xmlns": WA_XMLNS["MD"],
        },
        content=[
            BinaryNode(
                tag=WA_NODE_TAGS["LINK_CODE_COMPANION_REG"],
                attrs={
                    "jid": phone_jid,
                    "stage": WA_SIGNALING["LINK_CODE_STAGE_COMPANION_FINISH"],
                },
                content=[
                    BinaryNode(
                        tag="link_code_pairing_wrapped_key_bundle",
                        attrs={},
                        content=bytes(wrapped_key_bundle),
                    ),
                    BinaryNode(
                        tag="companion_identity_public",
                        attrs={},
                        content=bytes(companion_identity_public),
                    ),
                    BinaryNode(
                        tag=WA_NODE_TAGS["LINK_CODE_PAIRING_REF"],
                        attrs={},
                        content=bytes(ref),
                    ),
                ],
            )
        ],
    )
