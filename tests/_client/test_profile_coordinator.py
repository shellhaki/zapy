"""Profile coordinator tests (mirrors ``profile-coordinator.test.ts``)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import pytest

from zapy._client.coordinators.profile import (
    WaProfileCoordinatorOptions,
    WaProfilePictureResult,
    WaResolveUsernameInput,
    WaSetTextStatusInput,
    WaSetUsernameInput,
    create_profile_coordinator,
)
from zapy._infra.log import create_noop_logger
from zapy._signal.api.device_sync import SignalLidSyncError, SignalLidSyncResult
from zapy._transport.types import BinaryNode


def _iq_result(content: list[BinaryNode] | None = None) -> BinaryNode:
    """A bare ``<iq type=result>`` stanza, optionally with children."""
    return BinaryNode(tag="iq", attrs={"type": "result"}, content=content)


class _QueryStub:
    """Records ``query_with_context`` calls and replays one fixed result."""

    def __init__(self, response: BinaryNode) -> None:
        self.calls: list[dict[str, Any]] = []
        self.response = response

    async def __call__(
        self,
        context: str,
        node: BinaryNode,
        timeout_ms: int | None = None,
        context_data: dict[str, Any] | None = None,
        options: dict[str, Any] | None = None,
    ) -> BinaryNode:
        self.calls.append(
            {"context": context, "node": node, "contextData": context_data}
        )
        return self.response


class _MexSocket:
    """Records mex ``query`` calls and replays canned results."""

    def __init__(self, response: BinaryNode) -> None:
        self.calls: list[BinaryNode] = []
        self.response = response

    async def query(self, node: BinaryNode, timeout_ms: int) -> BinaryNode:
        self.calls.append(node)
        return self.response


def _null_mex() -> _MexSocket:
    return _MexSocket(_iq_result())


class _MutationsStub:
    """Records app-state ``set`` calls."""

    def __init__(self) -> None:
        self.set_calls: list[Any] = []

    async def set(self, input: Mapping[str, Any]) -> None:
        self.set_calls.append(input)


async def _test_sid() -> str:
    return "test-sid"


async def _noop_push_name(name: str) -> None:
    return None


async def _null_token(jid: str) -> BinaryNode | None:
    return None


async def _empty_lids(phone_jids: list[str]) -> list[Any]:
    return []


def _base_options(**overrides: Any) -> WaProfileCoordinatorOptions:
    fields: dict[str, Any] = {
        "query_with_context": _QueryStub(_iq_result()),
        "generate_sid": _test_sid,
        "mex_socket": _null_mex(),
        "query_lids_by_phone_jids": _empty_lids,
        "mutations": _MutationsStub(),
        "apply_own_push_name": _noop_push_name,
        "resolve_privacy_token_node": _null_token,
        "logger": create_noop_logger(),
    }
    fields.update(overrides)
    return WaProfileCoordinatorOptions(**fields)


def _usync_list_result(users: list[BinaryNode]) -> BinaryNode:
    return _iq_result(
        [
            BinaryNode(
                tag="usync",
                attrs={},
                content=[
                    BinaryNode(tag="list", attrs={}, content=users),
                ],
            )
        ]
    )


async def test_gets_profile_picture_url() -> None:
    query = _QueryStub(
        _iq_result(
            [
                BinaryNode(
                    tag="picture",
                    attrs={
                        "url": "https://pps.whatsapp.net/v/example.jpg",
                        "direct_path": "/v/t62/example",
                        "id": "12345",
                        "type": "preview",
                    },
                )
            ]
        )
    )
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    result = await coordinator.get_profile_picture("5511999999999@s.whatsapp.net")

    assert result.url == "https://pps.whatsapp.net/v/example.jpg"
    assert result.direct_path == "/v/t62/example"
    assert result.id == "12345"
    assert result.type == "preview"
    assert len(query.calls) == 1
    assert query.calls[0]["context"] == "profile.getPicture"
    assert query.calls[0]["node"].attrs["type"] == "get"
    assert query.calls[0]["node"].attrs["xmlns"] == "w:profile:picture"
    assert query.calls[0]["node"].attrs["target"] == "5511999999999@s.whatsapp.net"
    assert query.calls[0]["contextData"] == {
        "jid": "5511999999999@s.whatsapp.net",
        "type": "preview",
    }


async def test_returns_empty_result_when_no_picture_node() -> None:
    coordinator = create_profile_coordinator(_base_options())

    result = await coordinator.get_profile_picture("5511999999999@s.whatsapp.net")

    assert result == WaProfilePictureResult()


async def test_gets_full_image_picture_with_existing_id() -> None:
    query = _QueryStub(
        _iq_result(
            [
                BinaryNode(
                    tag="picture",
                    attrs={
                        "url": "https://pps.whatsapp.net/v/full.jpg",
                        "id": "99999",
                        "type": "image",
                    },
                )
            ]
        )
    )
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    await coordinator.get_profile_picture(
        "5511999999999@s.whatsapp.net", "image", "12345"
    )

    assert len(query.calls) == 1
    picture = query.calls[0]["node"].content[0]
    assert picture.attrs["type"] == "image"
    assert picture.attrs["query"] == "url"
    assert picture.attrs["id"] == "12345"


async def test_sets_profile_picture_and_returns_id() -> None:
    query = _QueryStub(_iq_result([BinaryNode(tag="picture", attrs={"id": "67890"})]))
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    picture_id = await coordinator.set_profile_picture(bytes([0xFF, 0xD8, 0xFF, 0xE0]))

    assert picture_id == "67890"
    assert len(query.calls) == 1
    assert query.calls[0]["context"] == "profile.setPicture"
    assert query.calls[0]["node"].attrs["type"] == "set"
    assert query.calls[0]["node"].attrs["xmlns"] == "w:profile:picture"
    assert query.calls[0]["contextData"] == {"targetJid": None, "size": 4}
    picture = query.calls[0]["node"].content[0]
    assert picture.tag == "picture"
    assert picture.attrs["type"] == "image"
    assert isinstance(picture.content, bytes)


async def test_sets_group_profile_picture_with_target_jid() -> None:
    query = _QueryStub(_iq_result([BinaryNode(tag="picture", attrs={"id": "111"})]))
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    await coordinator.set_profile_picture(bytes([1, 2, 3]), "120363@g.us")

    assert query.calls[0]["node"].attrs["target"] == "120363@g.us"


async def test_deletes_profile_picture() -> None:
    query = _QueryStub(_iq_result())
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    await coordinator.delete_profile_picture()

    assert len(query.calls) == 1
    assert query.calls[0]["context"] == "profile.deletePicture"
    assert query.calls[0]["node"].attrs["type"] == "set"
    assert query.calls[0]["node"].attrs["xmlns"] == "w:profile:picture"
    assert query.calls[0]["node"].content is None


def _status_usync_result(status_content: Any) -> BinaryNode:
    return _usync_list_result(
        [
            BinaryNode(
                tag="user",
                attrs={"jid": "5511999999999@s.whatsapp.net"},
                content=[BinaryNode(tag="status", attrs={}, content=status_content)],
            )
        ]
    )


async def test_gets_status_via_usync() -> None:
    query = _QueryStub(_status_usync_result("Hello World".encode("utf-8")))
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    result = await coordinator.get_status("5511999999999@s.whatsapp.net")

    assert result.status == "Hello World"
    assert len(query.calls) == 1
    assert query.calls[0]["context"] == "profile.getStatus"
    assert query.calls[0]["node"].attrs["xmlns"] == "usync"

    assert (
        await coordinator.get_about_status("5511999999999:3@s.whatsapp.net")
        == "Hello World"
    )
    assert query.calls[1]["context"] == "profile.getStatus"
    usync = query.calls[1]["node"].content[0]
    user = usync.content[1].content[0]
    assert user.attrs["jid"] == "5511999999999@s.whatsapp.net"


async def test_returns_null_status_when_no_content() -> None:
    query = _QueryStub(_status_usync_result(None))
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    result = await coordinator.get_status("5511999999999@s.whatsapp.net")

    assert result.status is None


async def test_returns_empty_string_for_status_code_401() -> None:
    query = _QueryStub(
        _usync_list_result(
            [
                BinaryNode(
                    tag="user",
                    attrs={"jid": "5511999999999@s.whatsapp.net"},
                    content=[BinaryNode(tag="status", attrs={"code": "401"})],
                )
            ]
        )
    )
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    result = await coordinator.get_status("5511999999999@s.whatsapp.net")

    assert result.status == ""


async def test_gets_multiple_profiles_via_usync() -> None:
    query = _QueryStub(
        _usync_list_result(
            [
                BinaryNode(
                    tag="user",
                    attrs={"jid": "a@s.whatsapp.net"},
                    content=[
                        BinaryNode(tag="picture", attrs={"id": "100"}),
                        BinaryNode(tag="status", attrs={}, content="Hey there"),
                    ],
                ),
                BinaryNode(
                    tag="user",
                    attrs={"jid": "b@s.whatsapp.net"},
                    content=[BinaryNode(tag="picture", attrs={"id": "200"})],
                ),
            ]
        )
    )
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    profiles = await coordinator.get_profiles(["a@s.whatsapp.net", "b@s.whatsapp.net"])

    assert len(profiles) == 2
    assert profiles[0].jid == "a@s.whatsapp.net"
    assert profiles[0].picture_id == 100
    assert profiles[0].status == "Hey there"
    assert profiles[1].jid == "b@s.whatsapp.net"
    assert profiles[1].picture_id == 200
    assert profiles[1].status is None
    assert len(query.calls) == 1
    assert query.calls[0]["context"] == "profile.getProfiles"


async def test_sets_status_text() -> None:
    query = _QueryStub(_iq_result())
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    await coordinator.set_status("Hello World")

    assert len(query.calls) == 1
    assert query.calls[0]["context"] == "profile.setStatus"
    assert query.calls[0]["node"].attrs["type"] == "set"
    assert query.calls[0]["node"].attrs["xmlns"] == "status"
    status = query.calls[0]["node"].content[0]
    assert status.tag == "status"
    assert status.content == "Hello World"


class _RecordingMutations(_MutationsStub):
    """Mutation stub that also records call ordering."""

    def __init__(self, events: list[str]) -> None:
        super().__init__()
        self.events = events

    async def set(self, input: Mapping[str, Any]) -> None:
        self.events.append("mutation")
        await super().set(input)


async def test_set_push_name_applies_locally_before_mutation() -> None:
    events: list[str] = []
    applied: list[str] = []
    mutations = _RecordingMutations(events)

    async def _apply(name: str) -> None:
        events.append("apply")
        applied.append(name)

    coordinator = create_profile_coordinator(
        _base_options(apply_own_push_name=_apply, mutations=mutations)
    )

    await coordinator.set_push_name("Maria")
    await coordinator.set_push_name("")

    assert applied == ["Maria", ""]
    assert mutations.set_calls == [
        {"schema": "SettingPushName", "name": "Maria"},
        {"schema": "SettingPushName", "name": ""},
    ]
    assert events == ["apply", "mutation", "apply", "mutation"]


async def test_sets_account_default_disappearing_mode() -> None:
    query = _QueryStub(_iq_result())
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    await coordinator.set_disappearing_mode(86400)

    assert len(query.calls) == 1
    assert query.calls[0]["context"] == "profile.setDisappearingMode"
    assert query.calls[0]["node"].attrs["type"] == "set"
    assert query.calls[0]["node"].attrs["xmlns"] == "disappearing_mode"
    assert query.calls[0]["node"].attrs["to"] == "s.whatsapp.net"
    child = query.calls[0]["node"].content[0]
    assert child.tag == "disappearing_mode"
    assert child.attrs["duration"] == "86400"
    assert query.calls[0]["contextData"] == {"durationSeconds": 86400}

    with pytest.raises(ValueError, match="invalid durationSeconds"):
        await coordinator.set_disappearing_mode(-1)
    with pytest.raises(ValueError, match="invalid durationSeconds"):
        await coordinator.set_disappearing_mode(1.5)  # type: ignore[arg-type]


async def test_gets_disappearing_mode_via_usync() -> None:
    query = _QueryStub(
        _usync_list_result(
            [
                BinaryNode(
                    tag="user",
                    attrs={"jid": "a@s.whatsapp.net"},
                    content=[
                        BinaryNode(
                            tag="disappearing_mode",
                            attrs={
                                "duration": "86400",
                                "t": "1700000000",
                                "ephemerality_disabled": "true",
                            },
                        )
                    ],
                ),
                BinaryNode(
                    tag="user",
                    attrs={"jid": "b@s.whatsapp.net"},
                    content=[
                        BinaryNode(
                            tag="disappearing_mode",
                            attrs={"duration": "0", "t": "1700000001"},
                        )
                    ],
                ),
            ]
        )
    )
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    results = await coordinator.get_disappearing_mode(
        ["a@s.whatsapp.net", "b@s.whatsapp.net"]
    )

    assert len(results) == 2
    assert results[0].duration == 86400
    assert results[0].timestamp == 1700000000
    assert results[0].ephemerality_disabled is True
    assert results[1].duration == 0
    assert results[1].timestamp == 1700000001
    assert results[1].ephemerality_disabled is False


async def test_returns_empty_disappearing_mode_for_empty_jids() -> None:
    query = _QueryStub(_iq_result())
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    results = await coordinator.get_disappearing_mode([])

    assert results == []
    assert query.calls == []


async def test_gets_text_statuses_via_usync() -> None:
    query = _QueryStub(
        _usync_list_result(
            [
                BinaryNode(
                    tag="user",
                    attrs={"jid": "a@s.whatsapp.net"},
                    content=[
                        BinaryNode(
                            tag="text_status",
                            attrs={
                                "text": "feeling great",
                                "ephemeral_duration_sec": "3600",
                                "last_update_time": "1700000000",
                            },
                            content=[BinaryNode(tag="emoji", attrs={"content": "🚀"})],
                        )
                    ],
                ),
                BinaryNode(
                    tag="user",
                    attrs={"jid": "b@s.whatsapp.net"},
                    content=[
                        BinaryNode(
                            tag="text_status",
                            attrs={
                                "text": " ",
                                "ephemeral_duration_sec": "-1",
                                "last_update_time": "1776181230",
                            },
                        )
                    ],
                ),
            ]
        )
    )
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    results = await coordinator.get_text_statuses(
        ["a@s.whatsapp.net", "b@s.whatsapp.net"]
    )

    assert len(results) == 2
    assert results[0].jid == "a@s.whatsapp.net"
    assert results[0].text == "feeling great"
    assert results[0].emoji == "🚀"
    assert results[0].ephemeral_duration_sec == 3600
    assert results[0].last_update_time == 1700000000
    assert results[1].jid == "b@s.whatsapp.net"
    assert results[1].text == " "
    assert results[1].emoji is None
    assert results[1].ephemeral_duration_sec == -1
    assert results[1].last_update_time == 1776181230
    assert len(query.calls) == 1
    assert query.calls[0]["context"] == "profile.getTextStatuses"
    assert query.calls[0]["node"].attrs["xmlns"] == "usync"


async def test_emits_null_text_status_entry_on_error_nodes() -> None:
    query = _QueryStub(
        _usync_list_result(
            [
                BinaryNode(
                    tag="user",
                    attrs={"jid": "a@s.whatsapp.net"},
                    content=[
                        BinaryNode(
                            tag="text_status",
                            attrs={},
                            content=[
                                BinaryNode(
                                    tag="error",
                                    attrs={"code": "404", "text": "not-found"},
                                )
                            ],
                        )
                    ],
                )
            ]
        )
    )
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    results = await coordinator.get_text_statuses(["a@s.whatsapp.net"])

    assert len(results) == 1
    assert results[0].jid == "a@s.whatsapp.net"
    assert results[0].text is None
    assert results[0].emoji is None
    assert results[0].ephemeral_duration_sec is None
    assert results[0].last_update_time is None


async def test_returns_empty_text_statuses_for_empty_jids() -> None:
    query = _QueryStub(_iq_result())
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    results = await coordinator.get_text_statuses([])

    assert results == []
    assert query.calls == []


def _mex_result_node(payload: dict[str, Any]) -> BinaryNode:
    return _iq_result(
        [
            BinaryNode(
                tag="result",
                attrs={},
                content=json.dumps(payload).encode("utf-8"),
            )
        ]
    )


def _mex_query_node(socket: _MexSocket) -> BinaryNode:
    assert len(socket.calls) == 1
    assert socket.calls[0].attrs["xmlns"] == "w:mex"
    content = socket.calls[0].content
    assert isinstance(content, list)
    assert content[0].tag == "query"
    return content[0]


def _mex_variables(socket: _MexSocket) -> dict[str, Any]:
    raw = _mex_query_node(socket).content
    assert isinstance(raw, (str, bytes))
    parsed: Any = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
    assert isinstance(parsed, dict)
    return parsed


async def test_sets_text_status_via_mex() -> None:
    socket = _MexSocket(_mex_result_node({"data": {"xwa2_update_text_status": {}}}))
    coordinator = create_profile_coordinator(_base_options(mex_socket=socket))

    await coordinator.set_text_status(
        WaSetTextStatusInput(
            text="feeling great", emoji="🚀", ephemeral_duration_sec=3600
        )
    )

    body = _mex_variables(socket)
    assert _mex_query_node(socket).attrs["query_id"] == "9152604461510864"
    assert body["variables"] == {
        "input": {
            "text": "feeling great",
            "emoji": {"content": "🚀"},
            "ephemeral_duration_sec": 3600,
        }
    }


async def test_set_text_status_normalizes_empty_inputs() -> None:
    socket = _MexSocket(_mex_result_node({"data": None}))
    coordinator = create_profile_coordinator(_base_options(mex_socket=socket))

    await coordinator.set_text_status(
        WaSetTextStatusInput(text="", ephemeral_duration_sec=3600)
    )

    body = _mex_variables(socket)
    assert body["variables"] == {"input": {"text": None, "ephemeral_duration_sec": 0}}


async def test_gets_usernames_via_usync() -> None:
    query = _QueryStub(
        _usync_list_result(
            [
                BinaryNode(
                    tag="user",
                    attrs={"jid": "a@s.whatsapp.net"},
                    content=[
                        BinaryNode(
                            tag="username",
                            attrs={},
                            content="alice".encode("utf-8"),
                        )
                    ],
                ),
                BinaryNode(
                    tag="user",
                    attrs={"jid": "b@s.whatsapp.net"},
                    content=[BinaryNode(tag="username", attrs={})],
                ),
                BinaryNode(
                    tag="user",
                    attrs={"jid": "c@s.whatsapp.net"},
                    content=[
                        BinaryNode(
                            tag="username",
                            attrs={},
                            content=[
                                BinaryNode(
                                    tag="error",
                                    attrs={"code": "404", "text": "not-found"},
                                )
                            ],
                        )
                    ],
                ),
            ]
        )
    )
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    results = await coordinator.get_usernames(
        ["a@s.whatsapp.net", "b@s.whatsapp.net", "c@s.whatsapp.net"]
    )

    assert len(results) == 3
    assert (results[0].jid, results[0].username) == ("a@s.whatsapp.net", "alice")
    assert (results[1].jid, results[1].username) == ("b@s.whatsapp.net", None)
    assert (results[2].jid, results[2].username) == ("c@s.whatsapp.net", None)
    assert len(query.calls) == 1
    assert query.calls[0]["context"] == "profile.getUsernames"


async def test_returns_empty_usernames_for_empty_jids() -> None:
    query = _QueryStub(_iq_result())
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    results = await coordinator.get_usernames([])

    assert results == []
    assert query.calls == []


async def test_get_own_username_parses_mex_payload() -> None:
    socket = _MexSocket(
        _mex_result_node(
            {
                "data": {
                    "xwa2_username_get": {
                        "username_info": {
                            "username": "me",
                            "state": "OWNED",
                            "pin": "1234",
                        }
                    }
                }
            }
        )
    )
    coordinator = create_profile_coordinator(_base_options(mex_socket=socket))

    result = await coordinator.get_own_username()

    assert result.username == "me"
    assert result.state == "OWNED"
    assert result.pin == "1234"


async def test_get_own_username_swallows_404_errors() -> None:
    socket = _MexSocket(
        _mex_result_node(
            {
                "errors": [
                    {
                        "message": "Not Found",
                        "path": ["xwa2_username_get"],
                        "extensions": {"error_code": 404},
                    }
                ]
            }
        )
    )
    coordinator = create_profile_coordinator(_base_options(mex_socket=socket))

    result = await coordinator.get_own_username()

    assert result.username is None
    assert result.state is None
    assert result.pin is None


async def test_get_own_username_returns_nulls_when_info_missing() -> None:
    socket = _MexSocket(
        _mex_result_node({"data": {"xwa2_username_get": {"username_info": None}}})
    )
    coordinator = create_profile_coordinator(_base_options(mex_socket=socket))

    result = await coordinator.get_own_username()

    assert result.username is None
    assert result.state is None
    assert result.pin is None


async def test_set_username_sends_mex_variables_with_defaults() -> None:
    socket = _MexSocket(
        _mex_result_node({"data": {"xwa2_username_set": {"result": "SUCCESS"}}})
    )
    coordinator = create_profile_coordinator(_base_options(mex_socket=socket))

    ok = await coordinator.set_username(WaSetUsernameInput(username="newhandle"))

    assert ok is True
    body = _mex_variables(socket)
    assert _mex_query_node(socket).attrs["query_id"] == "25757341163897635"
    assert body["variables"] == {
        "input": "newhandle",
        "reserved": False,
        "session_id": "",
        "source": "USER_INPUT",
    }


async def test_set_username_returns_false_on_non_success_result() -> None:
    socket = _MexSocket(
        _mex_result_node({"data": {"xwa2_username_set": {"result": "TAKEN"}}})
    )
    coordinator = create_profile_coordinator(_base_options(mex_socket=socket))

    assert await coordinator.set_username(WaSetUsernameInput(username="taken")) is False


async def test_delete_username_sends_empty_variables() -> None:
    socket = _MexSocket(
        _mex_result_node({"data": {"xwa2_username_set": {"result": "SUCCESS"}}})
    )
    coordinator = create_profile_coordinator(_base_options(mex_socket=socket))

    ok = await coordinator.delete_username()

    assert ok is True
    body = _mex_variables(socket)
    assert _mex_query_node(socket).attrs["query_id"] == "25757341163897635"
    assert body["variables"] == {}


async def test_returns_empty_array_for_empty_jids_list() -> None:
    query = _QueryStub(_iq_result())
    coordinator = create_profile_coordinator(_base_options(query_with_context=query))

    profiles = await coordinator.get_profiles([])

    assert profiles == []
    assert query.calls == []


async def test_resolves_lids_by_phone_numbers() -> None:
    seen: list[list[str]] = []

    async def _query(phone_jids: list[str]) -> list[Any]:
        seen.append(phone_jids)
        return [
            SignalLidSyncResult(
                queried_jid="5511999999999@s.whatsapp.net",
                phone_jid="5511999999999@s.whatsapp.net",
                lid_jid="1234@lid",
                exists=True,
                invalid=False,
                status="in",
            ),
            SignalLidSyncResult(
                queried_jid="5511888888888@s.whatsapp.net",
                phone_jid="5511888888888@s.whatsapp.net",
                lid_jid=None,
                exists=False,
                invalid=False,
                status="unanswered",
                error=SignalLidSyncError(code="429", backoff_seconds=30),
            ),
        ]

    coordinator = create_profile_coordinator(
        _base_options(query_lids_by_phone_jids=_query)
    )

    result = await coordinator.get_lids_by_phone_numbers(["+55 (11) 99999-9999"])

    assert len(result) == 2
    assert result[0].lid_jid == "1234@lid"
    assert result[0].status == "in"
    assert result[1].status == "unanswered"
    assert result[1].error is not None
    assert result[1].error.code == "429"
    assert result[1].error.backoff_seconds == 30
    assert len(seen) == 1
    assert seen[0] == ["5511999999999@s.whatsapp.net"]


async def test_returns_empty_lid_result_without_calling_port() -> None:
    called = False

    async def _query(phone_jids: list[str]) -> list[Any]:
        nonlocal called
        called = True
        return []

    coordinator = create_profile_coordinator(
        _base_options(query_lids_by_phone_jids=_query)
    )

    result = await coordinator.get_lids_by_phone_numbers([])

    assert result == []
    assert called is False


def _resolve_username_coordinator(
    result: BinaryNode, calls: list[dict[str, Any]] | None = None
) -> Any:
    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: int | None = None,
        context_data: dict[str, Any] | None = None,
        options: dict[str, Any] | None = None,
    ) -> BinaryNode:
        if calls is not None:
            calls.append({"node": node, "contextData": context_data})
        return result

    return create_profile_coordinator(_base_options(query_with_context=_query))


async def test_resolves_username_handle_to_lid() -> None:
    calls: list[dict[str, Any]] = []
    coordinator = _resolve_username_coordinator(
        _usync_list_result(
            [
                BinaryNode(
                    tag="user",
                    attrs={"jid": "88880000@lid"},
                    content=[
                        BinaryNode(
                            tag="contact",
                            attrs={"type": "in", "username": "@joao"},
                        ),
                        BinaryNode(
                            tag="business",
                            attrs={"pn_jid": "5511999999999@s.whatsapp.net"},
                        ),
                    ],
                )
            ]
        ),
        calls,
    )

    result = await coordinator.resolve_username(
        WaResolveUsernameInput(username="@joao:1234")
    )

    assert result.status == "found"
    assert result.jid == "88880000@lid"
    assert result.username == "joao"
    assert result.is_business is True
    assert result.pn_jid == "5511999999999@s.whatsapp.net"
    assert calls[0]["contextData"] == {"username": "joao", "withKey": True}


async def test_reports_key_required_and_unreachable_lookups() -> None:
    key_required = await _resolve_username_coordinator(
        _usync_list_result(
            [
                BinaryNode(
                    tag="user",
                    attrs={},
                    content=[
                        BinaryNode(
                            tag="contact", attrs={"type": "in", "username": "joao"}
                        )
                    ],
                )
            ]
        )
    ).resolve_username(WaResolveUsernameInput(username="joao"))
    assert key_required.status == "key-required"
    assert key_required.username == "joao"

    unreachable = await _resolve_username_coordinator(
        _usync_list_result(
            [
                BinaryNode(
                    tag="user",
                    attrs={"jid": "88880000@lid"},
                    content=[BinaryNode(tag="contact", attrs={"type": "out"})],
                )
            ]
        )
    ).resolve_username(WaResolveUsernameInput(username="joao"))
    assert unreachable.status == "not-found"

    empty = await _resolve_username_coordinator(
        _usync_list_result([])
    ).resolve_username(WaResolveUsernameInput(username="joao"))
    assert empty.status == "not-found"


async def test_rejects_invalid_usernames_and_keys_before_querying() -> None:
    queried = False

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: int | None = None,
        context_data: dict[str, Any] | None = None,
        options: dict[str, Any] | None = None,
    ) -> BinaryNode:
        nonlocal queried
        queried = True
        return _iq_result()

    coordinator = create_profile_coordinator(_base_options(query_with_context=_query))

    with pytest.raises(ValueError, match="invalid username"):
        await coordinator.resolve_username(WaResolveUsernameInput(username="ab"))
    with pytest.raises(ValueError, match="invalid username key"):
        await coordinator.resolve_username(
            WaResolveUsernameInput(username="joao", username_key="12")
        )
    with pytest.raises(ValueError, match="invalid username"):
        await coordinator.set_username(WaSetUsernameInput(username="www.joao"))
    with pytest.raises(ValueError, match="invalid username key"):
        await coordinator.set_username_key("12")
    assert queried is False


async def test_does_not_read_contact_error_as_key_required() -> None:
    result = await _resolve_username_coordinator(
        _usync_list_result(
            [
                BinaryNode(
                    tag="user",
                    attrs={},
                    content=[
                        BinaryNode(
                            tag="contact",
                            attrs={},
                            content=[
                                BinaryNode(
                                    tag="error",
                                    attrs={"code": "429", "text": "rate-limited"},
                                )
                            ],
                        )
                    ],
                )
            ]
        )
    ).resolve_username(WaResolveUsernameInput(username="joao"))

    assert result.status == "not-found"
