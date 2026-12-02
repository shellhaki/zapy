"""Privacy-token node builders (mirrors ``builders/privacy-token.ts``).

TEMPORARY: the ``WA_PRIVACY_TOKEN_*`` tables below are verbatim copies of
``src/protocol/privacy-token.ts``. They move to ``zapy._protocol`` once that
layer lands; the call-site shapes already match the canonical ones.
"""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_XMLNS
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode

# Verbatim ``src/protocol/privacy-token.ts``.
WA_PRIVACY_TOKEN_TYPES: dict[str, str] = {"TRUSTED_CONTACT": "trusted_contact"}
WA_PRIVACY_TOKEN_TAGS: dict[str, str] = {
    "TOKENS": "tokens",
    "TOKEN": "token",
    "TC_TOKEN": "tctoken",
    "CS_TOKEN": "cstoken",
}


def _to_user_jid(jid: str) -> str:
    """Strip the ``:device`` segment, mirroring ``toUserJid`` for this use."""
    at_index = jid.find("@")
    if at_index < 1:
        return jid
    colon_index = jid.find(":")
    if colon_index == -1 or colon_index > at_index:
        return jid
    return jid[:colon_index] + jid[at_index:]


@dataclass(frozen=True, slots=True)
class BuildPrivacyTokenIqInput:
    """One trusted-contact token publish: JID, timestamp, and token type."""

    jid: str = ""
    timestamp_s: int = 0
    type: str | None = None


def build_privacy_token_iq_node(input: BuildPrivacyTokenIqInput) -> BinaryNode:
    """Build the ``<tokens><token jid t type/>`` privacy IQ."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["PRIVACY"],
        [
            BinaryNode(
                tag=WA_PRIVACY_TOKEN_TAGS["TOKENS"],
                attrs={},
                content=[
                    BinaryNode(
                        tag=WA_PRIVACY_TOKEN_TAGS["TOKEN"],
                        attrs={
                            "jid": _to_user_jid(input.jid),
                            "t": str(input.timestamp_s),
                            "type": input.type
                            or WA_PRIVACY_TOKEN_TYPES["TRUSTED_CONTACT"],
                        },
                    )
                ],
            )
        ],
    )


def build_tc_token_message_node(token: bytes | bytearray) -> BinaryNode:
    """Build the receiver-mode ``<tctoken>`` presence-subscribe child."""
    return BinaryNode(
        tag=WA_PRIVACY_TOKEN_TAGS["TC_TOKEN"], attrs={}, content=bytes(token)
    )


def build_cs_token_message_node(hash: bytes | bytearray) -> BinaryNode:
    """Build the ``<cstoken>`` sender-mode token node."""
    return BinaryNode(
        tag=WA_PRIVACY_TOKEN_TAGS["CS_TOKEN"], attrs={}, content=bytes(hash)
    )


__all__ = [
    "BuildPrivacyTokenIqInput",
    "WA_PRIVACY_TOKEN_TAGS",
    "WA_PRIVACY_TOKEN_TYPES",
    "build_cs_token_message_node",
    "build_privacy_token_iq_node",
    "build_tc_token_message_node",
]
