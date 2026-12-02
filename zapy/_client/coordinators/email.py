"""Email coordinator (mirrors ``WaEmailCoordinator``).

Coordinates the email-on-account flow: read state, bind/unbind, request a
verification code, submit it, and confirm. Mobile-only: every method throws
against a regular Web/companion connection because the server rejects the IQ.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Protocol

from zapy._transport.node.builders.email import (
    WA_EMAIL_TAGS,
    BuildRequestEmailVerificationCodeInput,
    build_confirm_email_iq,
    build_get_email_iq,
    build_request_email_verification_code_iq,
    build_set_email_iq,
    build_verify_email_code_iq,
)
from zapy._transport.node.helpers import find_node_child, get_node_text_content
from zapy._transport.node.query import assert_iq_result
from zapy._transport.types import BinaryNode


@dataclass(frozen=True, slots=True)
class WaEmailStatus:
    """Bound email address plus verified/confirmed flags."""

    email: str | None = None
    verified: bool = False
    confirmed: bool = False


@dataclass(frozen=True, slots=True)
class WaEmailVerifyCodeResult:
    """Verification-code outcome: verified flag plus failure details."""

    verified: bool = False
    auto_verify_failed: bool = False
    email: str | None = None


class WaEmailCoordinator(Protocol):
    """Email-on-account flow: status, bind, code request, verify, confirm."""

    async def get_status(self) -> WaEmailStatus: ...
    async def set_email(
        self, email: str, context: str | None = None
    ) -> WaEmailStatus: ...
    async def request_verification_code(
        self, input: BuildRequestEmailVerificationCodeInput
    ) -> None: ...
    async def verify_code(self, code: str) -> WaEmailVerifyCodeResult: ...
    async def confirm(self, context: str | None = None) -> None: ...


def _parse_email_status(result: BinaryNode) -> WaEmailStatus:
    email_node = find_node_child(result, WA_EMAIL_TAGS["EMAIL"])
    if email_node is None:
        return WaEmailStatus(email=None, verified=False, confirmed=False)
    address_node = find_node_child(email_node, WA_EMAIL_TAGS["EMAIL_ADDRESS"])
    confirmed_node = find_node_child(email_node, WA_EMAIL_TAGS["CONFIRMED"])
    return WaEmailStatus(
        email=get_node_text_content(address_node),
        verified=email_node.attrs.get("verified") == "true",
        confirmed=(
            get_node_text_content(confirmed_node) == "true"
            if confirmed_node is not None
            else False
        ),
    )


def _parse_verify_code_result(result: BinaryNode) -> WaEmailVerifyCodeResult:
    email_node = find_node_child(result, WA_EMAIL_TAGS["EMAIL"])
    if email_node is None:
        return WaEmailVerifyCodeResult(
            verified=False, auto_verify_failed=False, email=None
        )
    auto_verify_node = find_node_child(email_node, WA_EMAIL_TAGS["AUTO_VERIFY"])
    address_node = find_node_child(email_node, WA_EMAIL_TAGS["EMAIL_ADDRESS"])
    return WaEmailVerifyCodeResult(
        verified=email_node.attrs.get("do_verify") == "true",
        auto_verify_failed=(
            get_node_text_content(auto_verify_node) == "fail"
            if auto_verify_node is not None
            else False
        ),
        email=get_node_text_content(address_node),
    )


def create_email_coordinator(
    *,
    query_with_context: Callable[..., Awaitable[BinaryNode]],
) -> WaEmailCoordinator:
    """Build an email coordinator backed by the given IQ query function."""

    class _Coordinator:
        async def get_status(self) -> WaEmailStatus:
            result = await query_with_context("email.getStatus", build_get_email_iq())
            assert_iq_result(result, "email.getStatus")
            return _parse_email_status(result)

        async def set_email(
            self, email: str, context: str | None = None
        ) -> WaEmailStatus:
            result = await query_with_context(
                "email.set",
                build_set_email_iq(email, context),
                None,
                {"context": context} if context is not None else {},
            )
            assert_iq_result(result, "email.set")
            return _parse_email_status(result)

        async def request_verification_code(
            self, input: BuildRequestEmailVerificationCodeInput
        ) -> None:
            result = await query_with_context(
                "email.requestCode",
                build_request_email_verification_code_iq(input),
                None,
                {
                    "languageCode": input.language_code,
                    "localeCode": input.locale_code,
                },
            )
            assert_iq_result(result, "email.requestCode")

        async def verify_code(self, code: str) -> WaEmailVerifyCodeResult:
            result = await query_with_context(
                "email.verifyCode", build_verify_email_code_iq(code)
            )
            assert_iq_result(result, "email.verifyCode")
            return _parse_verify_code_result(result)

        async def confirm(self, context: str | None = None) -> None:
            result = await query_with_context(
                "email.confirm",
                build_confirm_email_iq(context),
                None,
                {"context": context} if context is not None else {},
            )
            assert_iq_result(result, "email.confirm")

    return _Coordinator()


__all__ = [
    "WaEmailCoordinator",
    "WaEmailStatus",
    "WaEmailVerifyCodeResult",
    "create_email_coordinator",
]
