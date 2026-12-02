"""Port of ``business-profile-coordinator.test.ts`` (profile body subset).

The event parsers and media upload land with sibling layers, so the tests
inject minimal fakes at those seams and assert the IQ shapes and flows the
coordinator owns.
"""

from __future__ import annotations

import json
from typing import Any

from zapy._client.coordinators.business import create_business_coordinator
from zapy._infra.log import create_noop_logger
from zapy._transport.node.builders.business import WaEditBusinessProfileInput
from zapy._transport.types import BinaryNode


def _iq_result(content: list[BinaryNode] | None = None) -> BinaryNode:
    return BinaryNode(tag="iq", attrs={"type": "result"}, content=content)


def _fake_parsers() -> dict[str, Any]:
    def _parse_profile(node: BinaryNode) -> dict[str, Any] | None:
        if node.tag != "profile":
            return None
        entry: dict[str, Any] = {"jid": node.attrs.get("jid")}
        if isinstance(node.content, list):
            for child in node.content:
                if isinstance(child.content, str):
                    entry[child.tag] = child.content
        return entry

    def _parse_verified(node: BinaryNode) -> dict[str, Any] | None:
        if node.tag != "verified_name":
            return None
        return {"level": node.attrs.get("verified_level")}

    return {"profile": _parse_profile, "verified": _parse_verified}


def _harness(query: Any, **kwargs: Any) -> Any:
    parsers = _fake_parsers()

    async def _media_conn() -> Any:
        return {"hosts": []}

    async def _sid() -> str:
        return "test-sid"

    async def _upload(media: bytes, conn: object) -> dict[str, Any]:
        upload: dict[str, Any] = kwargs.get(
            "upload", {"status": "ok", "response_bytes": b"{}"}
        )
        return upload

    return create_business_coordinator(
        query_with_context=query,
        get_media_conn=_media_conn,
        logger=create_noop_logger(),
        generate_sid=_sid,
        parse_business_profile=parsers["profile"],
        parse_verified_name_node=parsers["verified"],
        upload_cover_photo_bytes=_upload,
    )


async def test_business_gets_full_profile_fields() -> None:
    calls: list[dict[str, Any]] = []

    async def _query(
        context: str, node: BinaryNode, timeout: Any = None, data: Any = None
    ) -> BinaryNode:
        calls.append({"context": context, "node": node, "data": data})
        return _iq_result(
            [
                BinaryNode(
                    tag="business_profile",
                    attrs={"v": "116"},
                    content=[
                        BinaryNode(
                            tag="profile",
                            attrs={"jid": "5511999999999@s.whatsapp.net", "tag": "42"},
                            content=[
                                BinaryNode(
                                    tag="description",
                                    attrs={},
                                    content="We sell things",
                                ),
                                BinaryNode(
                                    tag="address", attrs={}, content="123 Main St"
                                ),
                            ],
                        )
                    ],
                )
            ]
        )

    coordinator = _harness(_query)
    profiles = await coordinator.get_business_profile(["5511999999999@s.whatsapp.net"])
    assert len(profiles) == 1
    assert profiles[0]["jid"] == "5511999999999@s.whatsapp.net"
    assert profiles[0]["description"] == "We sell things"
    assert calls[0]["context"] == "business.getProfile"
    assert calls[0]["node"].attrs["type"] == "get"


async def test_business_get_profile_empty_for_no_jids() -> None:
    seen: list[str] = []

    async def _query(context: str, node: BinaryNode, *args: Any) -> BinaryNode:
        seen.append(context)
        return _iq_result()

    coordinator = _harness(_query)
    assert await coordinator.get_business_profile([]) == []
    assert seen == []


async def test_business_edit_profile_sends_delta_iq() -> None:
    calls: list[BinaryNode] = []

    async def _query(context: str, node: BinaryNode, *args: Any) -> BinaryNode:
        calls.append(node)
        return _iq_result()

    coordinator = _harness(_query)
    await coordinator.edit_business_profile(
        WaEditBusinessProfileInput(description="Fresh", email="biz@example.com")
    )
    assert len(calls) == 1
    assert calls[0].attrs["type"] == "set"
    assert calls[0].attrs["xmlns"] == "w:biz"


async def test_business_edit_profile_rejects_too_many_websites() -> None:
    from zapy._transport.node.builders.business import WaBusinessWebsite

    async def _query(context: str, node: BinaryNode, *args: Any) -> BinaryNode:
        return _iq_result()

    coordinator = _harness(_query)
    try:
        await coordinator.edit_business_profile(
            WaEditBusinessProfileInput(
                websites=(
                    WaBusinessWebsite(url="https://a.example"),
                    WaBusinessWebsite(url="https://b.example"),
                    WaBusinessWebsite(url="https://c.example"),
                )
            )
        )
    except ValueError as error:
        assert "at most 2 websites" in str(error)
    else:
        raise AssertionError("expected ValueError")


async def test_business_get_verified_name() -> None:
    async def _query(context: str, node: BinaryNode, *args: Any) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag="verified_name",
                    attrs={"verified_level": "2"},
                )
            ]
        )

    coordinator = _harness(_query)
    result = await coordinator.get_verified_name("5511999999999@s.whatsapp.net")
    assert result == {"level": "2"}


async def test_business_get_verified_name_none_when_absent() -> None:
    async def _query(context: str, node: BinaryNode, *args: Any) -> BinaryNode:
        return _iq_result()

    coordinator = _harness(_query)
    assert await coordinator.get_verified_name("1@s.whatsapp.net") is None


async def test_business_get_verified_names_empty_for_no_jids() -> None:
    seen: list[str] = []

    async def _query(context: str, node: BinaryNode, *args: Any) -> BinaryNode:
        seen.append(context)
        return _iq_result()

    coordinator = _harness(_query)
    assert await coordinator.get_verified_names([]) == []
    assert seen == []


async def test_business_update_and_delete_cover_photo() -> None:
    calls: list[dict[str, Any]] = []
    payload = {"fbid": "12345", "ts": "1700000000", "meta_hmac": "hmac-token"}

    async def _query(
        context: str, node: BinaryNode, timeout: Any = None, data: Any = None
    ) -> BinaryNode:
        calls.append({"context": context, "node": node})
        return _iq_result()

    coordinator = _harness(
        _query,
        upload={
            "status": "ok",
            "response_bytes": json.dumps(payload).encode("utf-8"),
        },
    )
    result = await coordinator.update_cover_photo(b"fake-bytes")
    assert result == {"id": "12345"}
    assert calls[0]["context"] == "business.updateCoverPhoto"

    await coordinator.delete_cover_photo("12345")
    assert calls[1]["context"] == "business.deleteCoverPhoto"


async def test_business_update_cover_photo_rejects_bad_upload_response() -> None:
    async def _query(context: str, node: BinaryNode, *args: Any) -> BinaryNode:
        return _iq_result()

    coordinator = _harness(
        _query, upload={"status": "ok", "response_bytes": b'{"fbid": "1"}'}
    )
    try:
        await coordinator.update_cover_photo(b"fake-bytes")
    except ValueError as error:
        assert "fbid/ts/meta_hmac" in str(error)
    else:
        raise AssertionError("expected ValueError")
