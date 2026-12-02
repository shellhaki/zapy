"""Port of ``presence-coordinator.test.ts``."""

from __future__ import annotations

from typing import Any

from zapy._client.coordinators.presence import create_presence_coordinator
from zapy._transport.types import BinaryNode


class Harness:
    def __init__(
        self,
        display_name: str | None = None,
        privacy_token_node: BinaryNode | None = None,
    ) -> None:
        self.sent: list[BinaryNode] = []
        self.token_requests: list[str] = []
        self.display_name = display_name
        self.privacy_token_node = privacy_token_node
        harness = self

        class _Creds:
            @property
            def me_display_name(self) -> str | None:
                return harness.display_name

        self._creds = _Creds() if display_name is not None else None
        self.coordinator = create_presence_coordinator(
            send_node=self._send,
            get_current_credentials=self._creds_fn,
            resolve_privacy_token_node=self._resolve,
        )

    async def _send(self, node: BinaryNode) -> None:
        self.sent.append(node)

    def _creds_fn(self) -> Any:
        return self._creds

    async def _resolve(self, jid: str) -> BinaryNode | None:
        self.token_requests.append(jid)
        return self.privacy_token_node


async def test_presence_send_emits_node_with_display_name() -> None:
    harness = Harness(display_name="Vinicius")
    await harness.coordinator.send("available")
    assert harness.sent == [
        BinaryNode(tag="presence", attrs={"type": "available", "name": "Vinicius"})
    ]


async def test_presence_send_omits_name_without_credentials() -> None:
    harness = Harness()
    await harness.coordinator.send("unavailable")
    assert len(harness.sent) == 1
    assert harness.sent[0].tag == "presence"
    assert harness.sent[0].attrs["type"] == "unavailable"
    assert "name" not in harness.sent[0].attrs


async def test_presence_send_chatstate_forwards_jid_and_state() -> None:
    harness = Harness()
    await harness.coordinator.send_chatstate(
        "5511999999999@s.whatsapp.net", state="composing"
    )
    assert len(harness.sent) == 1
    assert harness.sent[0].tag == "chatstate"
    assert harness.sent[0].attrs["to"] == "5511999999999@s.whatsapp.net"


async def test_presence_subscribe_sends_subscribe_node() -> None:
    harness = Harness()
    await harness.coordinator.subscribe("5511999999999@s.whatsapp.net")
    assert len(harness.sent) == 1
    assert harness.sent[0].tag == "presence"
    assert harness.sent[0].attrs["type"] == "subscribe"
    assert harness.sent[0].attrs["to"] == "5511999999999@s.whatsapp.net"
    assert harness.sent[0].content is None


async def test_presence_subscribe_attaches_tctoken_when_held() -> None:
    token = BinaryNode(tag="tctoken", attrs={}, content=b"\x01\x02\x03")
    harness = Harness(privacy_token_node=token)
    await harness.coordinator.subscribe("5511999999999@s.whatsapp.net")
    assert harness.token_requests == ["5511999999999@s.whatsapp.net"]
    assert harness.sent[0].content == [token]


async def test_presence_subscribe_skips_tctoken_for_group_jids() -> None:
    token = BinaryNode(tag="tctoken", attrs={}, content=b"\x01")
    harness = Harness(privacy_token_node=token)
    await harness.coordinator.subscribe("123456789-987654321@g.us")
    assert harness.token_requests == []
    assert harness.sent[0].content is None
