"""Port of ``status-coordinator.test.ts``."""

from __future__ import annotations

from typing import Any

from zapy._client.coordinators.status import (
    WaRevokeStatusInput,
    WaSendStatusInput,
    create_status_coordinator,
)


class FakeAppStateMutations:
    def __init__(self) -> None:
        self.set_status_privacy_calls: list[object] = []
        self.set_user_status_mute_calls: list[tuple[str, bool]] = []

    async def set_broadcast_list(self, input: object) -> None:
        raise AssertionError("not used")

    async def remove_broadcast_list(self, id: str) -> None:
        raise AssertionError("not used")

    async def set_status_privacy(self, input: object) -> None:
        self.set_status_privacy_calls.append(input)

    async def set_user_status_mute(self, jid: str, muted: bool) -> None:
        self.set_user_status_mute_calls.append((jid, muted))


def _publish_result(id: str) -> dict[str, Any]:
    return {"id": id, "ack": {"code": 200}}


async def test_status_set_privacy_delegates_to_app_state() -> None:
    mutations = FakeAppStateMutations()
    coordinator = create_status_coordinator(
        app_state_mutations=mutations,
        build_message_content=_unexpected_build,
        publish_status_message=_unexpected_publish,
    )
    await coordinator.set_privacy({"mode": "CONTACTS"})
    assert mutations.set_status_privacy_calls == [{"mode": "CONTACTS"}]


async def test_status_set_user_muted_delegates_to_app_state() -> None:
    mutations = FakeAppStateMutations()
    coordinator = create_status_coordinator(
        app_state_mutations=mutations,
        build_message_content=_unexpected_build,
        publish_status_message=_unexpected_publish,
    )
    await coordinator.set_user_muted("5511000000000@s.whatsapp.net", True)
    assert mutations.set_user_status_mute_calls == [
        ("5511000000000@s.whatsapp.net", True)
    ]


async def test_status_send_converts_conversation_to_extended_text() -> None:
    publishes: list[dict[str, Any]] = []

    async def _build(content: object) -> Any:
        assert content == "hi status"
        return {"message": {"conversation": "hi status"}}

    async def _publish(**kwargs: Any) -> Any:
        publishes.append(
            {
                "message": kwargs["message"],
                "recipients": kwargs["recipients"],
                "status_setting": kwargs["status_setting"],
            }
        )
        return _publish_result("status-1")

    coordinator = create_status_coordinator(
        app_state_mutations=FakeAppStateMutations(),
        build_message_content=_build,
        publish_status_message=_publish,
    )
    result = await coordinator.send(
        WaSendStatusInput(
            content="hi status",
            recipients=("5511000000000@lid",),
            status_setting="denylist",
        )
    )
    assert isinstance(result, dict)
    assert result["id"] == "status-1"
    assert len(publishes) == 1
    assert publishes[0]["status_setting"] == "denylist"
    assert publishes[0]["recipients"] == ("5511000000000@lid",)
    assert publishes[0]["message"]["extendedTextMessage"] == {"text": "hi status"}
    assert publishes[0]["message"]["conversation"] is None


async def test_status_send_passes_prebuilt_proto_unchanged() -> None:
    captured: dict[str, Any] = {}

    async def _build(content: object) -> Any:
        assert isinstance(content, dict)
        return {"message": content}

    async def _publish(**kwargs: Any) -> Any:
        captured.update(kwargs["message"])
        return _publish_result("status-2")

    coordinator = create_status_coordinator(
        app_state_mutations=FakeAppStateMutations(),
        build_message_content=_build,
        publish_status_message=_publish,
    )
    await coordinator.send(
        WaSendStatusInput(
            content={"extendedTextMessage": {"text": "already wrapped"}},
            recipients=("5511000000000@lid",),
        )
    )
    assert captured["extendedTextMessage"] == {"text": "already wrapped"}


async def test_status_revoke_emits_revoke_for_status_broadcast() -> None:
    captured: dict[str, Any] = {}

    async def _publish(**kwargs: Any) -> Any:
        captured.update(kwargs["message"])
        return _publish_result("revoke-1")

    coordinator = create_status_coordinator(
        app_state_mutations=FakeAppStateMutations(),
        build_message_content=_unexpected_build,
        publish_status_message=_publish,
    )
    await coordinator.revoke_status(
        WaRevokeStatusInput(message_id="MSG_ID", recipients=("5511000000000@lid",))
    )
    protocol = captured["protocolMessage"]
    assert protocol["type"] == 1
    assert protocol["key"]["id"] == "MSG_ID"
    assert protocol["key"]["fromMe"] is True
    assert protocol["key"]["remoteJid"] == "status@broadcast"


async def _unexpected_build(content: object) -> Any:
    raise AssertionError("build not expected")


async def _unexpected_publish(**kwargs: Any) -> Any:
    raise AssertionError("publish not expected")
