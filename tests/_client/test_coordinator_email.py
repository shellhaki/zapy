"""Port of ``email-coordinator.test.ts``."""

from __future__ import annotations

from typing import Any

from zapy._client.coordinators.email import (
    create_email_coordinator,
)
from zapy._transport.node.builders.email import (
    WA_EMAIL_CONTEXTS,
    WA_EMAIL_ERROR_CODES,
    WA_EMAIL_TAGS,
    BuildRequestEmailVerificationCodeInput,
)
from zapy._transport.types import BinaryNode


def _iq_result(content: list[BinaryNode] | None = None) -> BinaryNode:
    return BinaryNode(tag="iq", attrs={"type": "result"}, content=content)


def _iq_error(code: int, text: str = "oops") -> BinaryNode:
    return BinaryNode(
        tag="iq",
        attrs={"type": "error"},
        content=[BinaryNode(tag="error", attrs={"code": str(code), "text": text})],
    )


async def test_email_parses_get_set_status() -> None:
    calls: list[dict[str, Any]] = []

    async def _query(context: str, node: BinaryNode, *args: Any) -> BinaryNode:
        calls.append({"context": context, "node": node})
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_EMAIL_TAGS["EMAIL"],
                    attrs={"verified": "true"},
                    content=[
                        BinaryNode(
                            tag=WA_EMAIL_TAGS["EMAIL_ADDRESS"],
                            attrs={},
                            content="foo@bar.com",
                        ),
                        BinaryNode(
                            tag=WA_EMAIL_TAGS["CONFIRMED"], attrs={}, content="true"
                        ),
                    ],
                )
            ]
        )

    coordinator = create_email_coordinator(query_with_context=_query)
    status = await coordinator.get_status()
    assert status.email == "foo@bar.com"
    assert status.verified is True
    assert status.confirmed is True
    assert calls[0]["context"] == "email.getStatus"
    assert calls[0]["node"].attrs["type"] == "get"

    set_status = await coordinator.set_email(
        "foo@bar.com", WA_EMAIL_CONTEXTS["ONBOARDING"]
    )
    assert set_status.email == "foo@bar.com"
    assert calls[1]["context"] == "email.set"
    assert calls[1]["node"].attrs["type"] == "set"


async def test_email_returns_empty_status_without_email_child() -> None:
    async def _query(context: str, node: BinaryNode, *args: Any) -> BinaryNode:
        return _iq_result()

    coordinator = create_email_coordinator(query_with_context=_query)
    status = await coordinator.get_status()
    assert status.email is None
    assert status.verified is False
    assert status.confirmed is False


async def test_email_parses_verify_code_and_auto_verify_fail() -> None:
    async def _query(context: str, node: BinaryNode, *args: Any) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_EMAIL_TAGS["EMAIL"],
                    attrs={"do_verify": "true"},
                    content=[
                        BinaryNode(
                            tag=WA_EMAIL_TAGS["AUTO_VERIFY"],
                            attrs={},
                            content="fail",
                        ),
                        BinaryNode(
                            tag=WA_EMAIL_TAGS["EMAIL_ADDRESS"],
                            attrs={},
                            content="foo@bar.com",
                        ),
                    ],
                )
            ]
        )

    coordinator = create_email_coordinator(query_with_context=_query)
    result = await coordinator.verify_code("123456")
    assert result.verified is True
    assert result.auto_verify_failed is True
    assert result.email == "foo@bar.com"


async def test_email_surfaces_server_iq_error_with_code() -> None:
    async def _query(context: str, node: BinaryNode, *args: Any) -> BinaryNode:
        return _iq_error(WA_EMAIL_ERROR_CODES["CODE_INCORRECT"], "bad")

    coordinator = create_email_coordinator(query_with_context=_query)
    try:
        await coordinator.verify_code("999999")
    except ValueError as error:
        assert "email.verifyCode" in str(error)
        assert str(WA_EMAIL_ERROR_CODES["CODE_INCORRECT"]) in str(error)
        assert "bad" in str(error)
    else:
        raise AssertionError("expected ValueError")


async def test_email_request_code_and_confirm_pass_through() -> None:
    calls: list[dict[str, Any]] = []

    async def _query(context: str, node: BinaryNode, *args: Any) -> BinaryNode:
        calls.append({"context": context, "node": node})
        return _iq_result()

    coordinator = create_email_coordinator(query_with_context=_query)
    await coordinator.request_verification_code(
        BuildRequestEmailVerificationCodeInput(language_code="pt", locale_code="BR")
    )
    await coordinator.confirm(WA_EMAIL_CONTEXTS["SETTINGS"])
    assert calls[0]["context"] == "email.requestCode"
    assert calls[0]["node"].attrs["type"] == "set"
    assert calls[1]["context"] == "email.confirm"
    assert calls[1]["node"].attrs["type"] == "set"
