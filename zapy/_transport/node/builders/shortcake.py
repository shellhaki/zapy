"""Shortcake node builders (full implementation of ``builders/shortcake.ts``)."""

from __future__ import annotations

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode


def _md_iq(iq_type: str, content: bytes | str | list[BinaryNode] | None) -> BinaryNode:
    return build_iq_node(iq_type, _defaults.HOST_DOMAIN, WA_XMLNS["MD"], content)


def build_get_passkey_request_options_request_node() -> BinaryNode:
    """``<iq type=get xmlns=md><passkey_request_options/></iq>``."""
    return _md_iq(
        WA_IQ_TYPES["GET"],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["PASSKEY_REQUEST_OPTIONS"], attrs={}, content=None
            )
        ],
    )


def build_shortcake_get_ref_request_node() -> BinaryNode:
    """``<iq type=get xmlns=md><ref/></iq>``."""
    return _md_iq(
        WA_IQ_TYPES["GET"],
        [BinaryNode(tag=WA_NODE_TAGS["REF"], attrs={}, content=None)],
    )


def build_set_passkey_prologue_request_node(
    *,
    credential_id: bytes | bytearray,
    webauthn_assertion: bytes | bytearray,
    prologue_payload: bytes | bytearray,
    pairing_handoff_proof: bytes | bytearray | None = None,
) -> BinaryNode:
    """``<iq type=set xmlns=md><passkey_prologue>…</passkey_prologue></iq>``."""
    children = [
        BinaryNode(tag="credential_id", attrs={}, content=bytes(credential_id)),
        BinaryNode(
            tag="webauthn_assertion", attrs={}, content=bytes(webauthn_assertion)
        ),
        BinaryNode(tag="prologue_payload", attrs={}, content=bytes(prologue_payload)),
    ]
    if pairing_handoff_proof:
        children.append(
            BinaryNode(
                tag="pairing_handoff_proof",
                attrs={},
                content=bytes(pairing_handoff_proof),
            )
        )
    return _md_iq(
        WA_IQ_TYPES["SET"],
        [BinaryNode(tag="passkey_prologue", attrs={}, content=children)],
    )


def build_set_companion_nonce_request_node(
    companion_nonce: bytes | bytearray,
) -> BinaryNode:
    """``<iq type=set xmlns=md><companion_nonce/></iq>``."""
    return _md_iq(
        WA_IQ_TYPES["SET"],
        [BinaryNode(tag="companion_nonce", attrs={}, content=bytes(companion_nonce))],
    )


def build_set_encrypted_pairing_request_request_node(
    encrypted_pairing_request: bytes | bytearray,
) -> BinaryNode:
    """``<iq type=set xmlns=md><encrypted_pairing_request/></iq>``."""
    return _md_iq(
        WA_IQ_TYPES["SET"],
        [
            BinaryNode(
                tag="encrypted_pairing_request",
                attrs={},
                content=bytes(encrypted_pairing_request),
            )
        ],
    )
