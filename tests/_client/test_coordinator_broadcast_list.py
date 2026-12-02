"""Port of ``broadcast-list-coordinator.test.ts``."""

from __future__ import annotations

from typing import Any

from zapy._client.coordinators.broadcast_list import (
    WaSendBroadcastListMessageInput,
    create_broadcast_list_coordinator,
)


class FakeAppStateMutations:
    def __init__(self) -> None:
        self.set_broadcast_list_calls: list[object] = []
        self.remove_broadcast_list_calls: list[str] = []

    async def set_broadcast_list(self, input: object) -> None:
        self.set_broadcast_list_calls.append(input)

    async def remove_broadcast_list(self, id: str) -> None:
        self.remove_broadcast_list_calls.append(id)

    async def set_status_privacy(self, input: object) -> None:
        raise AssertionError("not used")

    async def set_user_status_mute(self, jid: str, muted: bool) -> None:
        raise AssertionError("not used")


def _publish_result(id: str) -> dict[str, Any]:
    return {"id": id, "ack": {"code": 200}}


async def test_broadcast_list_set_list_delegates_to_app_state() -> None:
    mutations = FakeAppStateMutations()
    coordinator = create_broadcast_list_coordinator(
        app_state_mutations=mutations,
        build_message_content=_unexpected_build,
        publish_broadcast_list_message=_unexpected_publish,
    )
    input = {"id": "list-1", "listName": "Friends", "participants": []}
    await coordinator.set_list(input)
    assert mutations.set_broadcast_list_calls == [input]


async def test_broadcast_list_remove_list_delegates_to_app_state() -> None:
    mutations = FakeAppStateMutations()
    coordinator = create_broadcast_list_coordinator(
        app_state_mutations=mutations,
        build_message_content=_unexpected_build,
        publish_broadcast_list_message=_unexpected_publish,
    )
    await coordinator.remove_list("list-1")
    assert mutations.remove_broadcast_list_calls == ["list-1"]


async def test_broadcast_list_send_forwards_built_message_and_recipients() -> None:
    sends: list[dict[str, Any]] = []

    async def _build(content: object) -> Any:
        assert content == "hello list"
        return {"message": {"conversation": "hello list"}}

    async def _publish(**kwargs: Any) -> Any:
        sends.append(
            {
                "list_jid": kwargs["list_jid"],
                "message": kwargs["message"],
                "recipients": kwargs["recipients"],
            }
        )
        return _publish_result("msg-1")

    coordinator = create_broadcast_list_coordinator(
        app_state_mutations=FakeAppStateMutations(),
        build_message_content=_build,
        publish_broadcast_list_message=_publish,
    )
    result = await coordinator.send(
        WaSendBroadcastListMessageInput(
            list_jid="list-1@broadcast",
            content="hello list",
            recipients=("a@lid", "b@lid"),
        )
    )
    assert isinstance(result, dict)
    assert result["id"] == "msg-1"
    assert len(sends) == 1
    assert sends[0]["list_jid"] == "list-1@broadcast"
    assert sends[0]["message"] == {"conversation": "hello list"}
    assert sends[0]["recipients"] == ("a@lid", "b@lid")


async def test_broadcast_list_send_merges_upload_into_result() -> None:
    async def _build(content: object) -> Any:
        return {"message": {"conversation": "hi"}, "upload": {"handle": "u1"}}

    async def _publish(**kwargs: Any) -> Any:
        return _publish_result("msg-2")

    coordinator = create_broadcast_list_coordinator(
        app_state_mutations=FakeAppStateMutations(),
        build_message_content=_build,
        publish_broadcast_list_message=_publish,
    )
    result = await coordinator.send(
        WaSendBroadcastListMessageInput(
            list_jid="list-1@broadcast", content="hi", recipients=()
        )
    )
    assert isinstance(result, dict)
    assert result["upload"] == {"handle": "u1"}


async def _unexpected_build(content: object) -> Any:
    raise AssertionError("build not expected")


async def _unexpected_publish(**kwargs: Any) -> Any:
    raise AssertionError("publish not expected")
