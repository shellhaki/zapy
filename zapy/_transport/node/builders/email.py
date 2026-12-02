"""Email node builders (mirrors ``src/transport/node/builders/email.ts``).

TEMPORARY: the ``WA_EMAIL_*`` tables below are verbatim copies of
``src/protocol/email.ts``. They move to ``zapy._protocol`` once that layer
lands; the call-site shapes already match the canonical ones.
"""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode

# Verbatim ``src/protocol/email.ts`` (the ``urn:xmpp:whatsapp:account`` xmlns
# has no ``zapy._protocol.nodes.WA_XMLNS`` row yet).
WA_EMAIL_XMLNS: str = "urn:xmpp:whatsapp:account"

WA_EMAIL_TAGS: dict[str, str] = {
    "EMAIL": "email",
    "EMAIL_ADDRESS": "email_address",
    "VERIFY_EMAIL": "verify_email",
    "CONFIRM_EMAIL": "confirm_email",
    "CONTEXT": "context",
    "CODE": "code",
    "LG": "lg",
    "LC": "lc",
    "AUTO_VERIFY": "auto_verify",
    "CONFIRMED": "confirmed",
}

WA_EMAIL_CONTEXTS: dict[str, str] = {
    "ONBOARDING": "onboarding",
    "SETTINGS": "settings",
}

WA_EMAIL_LIMITS: dict[str, int] = {
    "EMAIL_MAX_LENGTH": 320,
    "CODE_LENGTH": 6,
    "LOCALE_MIN_LENGTH": 2,
    "LOCALE_MAX_LENGTH": 3,
}

WA_EMAIL_ERROR_CODES: dict[str, int] = {
    "FORBIDDEN": 403,
    "LOCKOUT": 534,
    "CODE_EXPIRED": 535,
    "CODE_INCORRECT": 536,
    "TOO_MANY_RETRIES": 537,
}


def build_get_email_iq() -> BinaryNode:
    """Build the ``<iq type=get>`` reading the bound email state."""
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        _defaults.HOST_DOMAIN,
        WA_EMAIL_XMLNS,
        [BinaryNode(tag=WA_EMAIL_TAGS["EMAIL"], attrs={})],
    )


def build_set_email_iq(email: str, context: str | None = None) -> BinaryNode:
    """Build the ``<iq type=set>`` binding (or rebinding) an address."""
    if len(email) == 0 or len(email) > WA_EMAIL_LIMITS["EMAIL_MAX_LENGTH"]:
        raise ValueError(
            "email length must be between 1 and "
            f"{WA_EMAIL_LIMITS['EMAIL_MAX_LENGTH']} chars"
        )
    email_children: list[BinaryNode] = []
    if context is not None:
        email_children.append(
            BinaryNode(tag=WA_EMAIL_TAGS["CONTEXT"], attrs={}, content=context)
        )
    email_children.append(
        BinaryNode(tag=WA_EMAIL_TAGS["EMAIL_ADDRESS"], attrs={}, content=email)
    )
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_EMAIL_XMLNS,
        [BinaryNode(tag=WA_EMAIL_TAGS["EMAIL"], attrs={}, content=email_children)],
    )


@dataclass(frozen=True, slots=True)
class BuildRequestEmailVerificationCodeInput:
    """Locales the verification email is composed in."""

    language_code: str = ""
    locale_code: str = ""


def _assert_locale_field(field: str, value: str) -> None:
    if (
        len(value) < WA_EMAIL_LIMITS["LOCALE_MIN_LENGTH"]
        or len(value) > WA_EMAIL_LIMITS["LOCALE_MAX_LENGTH"]
    ):
        raise ValueError(
            f"{field} must be between {WA_EMAIL_LIMITS['LOCALE_MIN_LENGTH']}"
            f" and {WA_EMAIL_LIMITS['LOCALE_MAX_LENGTH']} chars"
        )


def build_request_email_verification_code_iq(
    input: BuildRequestEmailVerificationCodeInput,
) -> BinaryNode:
    """Build the ``<iq type=set>`` asking the server for a code email."""
    _assert_locale_field("languageCode", input.language_code)
    _assert_locale_field("localeCode", input.locale_code)
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_EMAIL_XMLNS,
        [
            BinaryNode(
                tag=WA_EMAIL_TAGS["VERIFY_EMAIL"],
                attrs={},
                content=[
                    BinaryNode(
                        tag=WA_EMAIL_TAGS["LG"], attrs={}, content=input.language_code
                    ),
                    BinaryNode(
                        tag=WA_EMAIL_TAGS["LC"], attrs={}, content=input.locale_code
                    ),
                ],
            )
        ],
    )


def build_verify_email_code_iq(code: str) -> BinaryNode:
    """Build the ``<iq type=set>`` submitting a verification code."""
    if len(code) != WA_EMAIL_LIMITS["CODE_LENGTH"]:
        raise ValueError(
            f"verification code must be exactly {WA_EMAIL_LIMITS['CODE_LENGTH']} chars"
        )
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_EMAIL_XMLNS,
        [
            BinaryNode(
                tag=WA_EMAIL_TAGS["VERIFY_EMAIL"],
                attrs={},
                content=[BinaryNode(tag=WA_EMAIL_TAGS["CODE"], attrs={}, content=code)],
            )
        ],
    )


def build_confirm_email_iq(context: str | None = None) -> BinaryNode:
    """Build the ``<iq type=set>`` confirming email ownership."""
    children = (
        [BinaryNode(tag=WA_EMAIL_TAGS["CONTEXT"], attrs={}, content=context)]
        if context is not None
        else None
    )
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_EMAIL_XMLNS,
        [BinaryNode(tag=WA_EMAIL_TAGS["CONFIRM_EMAIL"], attrs={}, content=children)],
    )


__all__ = [
    "BuildRequestEmailVerificationCodeInput",
    "WA_EMAIL_CONTEXTS",
    "WA_EMAIL_ERROR_CODES",
    "WA_EMAIL_LIMITS",
    "WA_EMAIL_TAGS",
    "WA_EMAIL_XMLNS",
    "build_confirm_email_iq",
    "build_get_email_iq",
    "build_request_email_verification_code_iq",
    "build_set_email_iq",
    "build_verify_email_code_iq",
]
