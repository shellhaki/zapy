"""Port of the app-state sync key section of ``messaging.test.ts``."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pytest

from zapy._infra.log import create_noop_logger
from zapy._message.client import WaMessageAckMetadata, WaMessagePublishResult
from zapy._message.messaging.fanout import DeviceFanoutResolver
from zapy._message.messaging.key_protocol import (
    WaAppStateSyncKey,
    create_app_state_sync_key_protocol,
)
from zapy._proto import WAProto_pb2
from zapy._transport.types import BinaryNode

_LOGGER = create_noop_logger()


class _Fanout(DeviceFanoutResolver):
    async def resolve_direct_fanout_device_jids(
        self, recipient_jid: str, self_device_jid_for_recipient: str
    ) -> Sequence[str]:
        raise NotImplementedError

    async def resolve_group_participant_device_jids(
        self, participant_user_jids: Sequence[str]
    ) -> Sequence[str]:
        raise NotImplementedError

    async def resolve_own_peer_device_jids(self) -> Sequence[str]:
        return ["551100000000:2@s.whatsapp.net", "551100000000:3@s.whatsapp.net"]

    def resolve_self_device_jid_for_recipient(
        self, recipient_jid: str, me_jid: str, me_lid: str | None
    ) -> str:
        raise NotImplementedError


async def test_key_protocol_requests_keys_from_peers_and_dedupes() -> None:
    published: list[dict[str, Any]] = []

    async def publish(
        device_jid: str, protocol_message: dict[str, Any]
    ) -> WaMessagePublishResult:
        published.append({"to": device_jid, "protocolType": protocol_message["type"]})
        return WaMessagePublishResult(
            id="msg-id",
            attempts=1,
            ack_node=BinaryNode(tag="ack", attrs={}),
            ack=WaMessageAckMetadata(refresh_lid=False),
        )

    protocol = create_app_state_sync_key_protocol(
        publish_protocol_message_to_device=publish,
        fanout_resolver=_Fanout(
            signal_device_sync=None,  # type: ignore[arg-type]
            get_current_credentials=lambda: None,
            logger=_LOGGER,
        ),
        get_current_credentials=lambda: _Creds("551100000000:1@s.whatsapp.net", None),
        logger=_LOGGER,
    )
    peer_devices = await protocol.request_keys(
        [bytes([1, 2, 3]), bytes([1, 2, 3]), b""]
    )
    assert list(peer_devices) == [
        "551100000000:2@s.whatsapp.net",
        "551100000000:3@s.whatsapp.net",
    ]
    assert len(published) == 2
    expected = WAProto_pb2.Message.ProtocolMessage.Type.Value(
        "APP_STATE_SYNC_KEY_REQUEST"
    )
    assert all(entry["protocolType"] == expected for entry in published)


async def test_key_protocol_send_share_drops_malformed_key_ids() -> None:
    sent: list[tuple[str, dict[str, Any]]] = []

    async def publish(
        device_jid: str, protocol_message: dict[str, Any]
    ) -> WaMessagePublishResult:
        sent.append((device_jid, protocol_message))
        return WaMessagePublishResult(id="x", attempts=1)

    protocol = create_app_state_sync_key_protocol(
        publish_protocol_message_to_device=publish,
        fanout_resolver=_Fanout(
            signal_device_sync=None,  # type: ignore[arg-type]
            get_current_credentials=lambda: None,
            logger=_LOGGER,
        ),
        get_current_credentials=lambda: _Creds("551100000000:1@s.whatsapp.net", None),
        logger=_LOGGER,
    )
    good_id = bytes([0, 1, 2, 3, 4, 5])
    await protocol.send_key_share(
        "551100000000:2@s.whatsapp.net",
        [
            WaAppStateSyncKey(key_id=good_id, key_data=b"secret", timestamp=1700000000),
            WaAppStateSyncKey(key_id=b"short", key_data=b"x", timestamp=1),
        ],
        missing_key_ids=[b"", b"nope", bytes([9, 9, 9, 9, 9, 9])],
    )
    assert len(sent) == 1
    to, message = sent[0]
    assert to == "551100000000:2@s.whatsapp.net"
    assert message["type"] == WAProto_pb2.Message.ProtocolMessage.Type.Value(
        "APP_STATE_SYNC_KEY_SHARE"
    )
    keys = message["appStateSyncKeyShare"]["keys"]
    assert keys[0]["keyId"] == {"keyId": good_id}
    assert keys[0]["keyData"]["keyData"] == b"secret"
    assert keys[0]["keyData"]["timestamp"] == 1700000000
    assert keys[1] == {"keyId": {"keyId": bytes([9, 9, 9, 9, 9, 9])}}


async def test_key_protocol_requires_registered_identity() -> None:
    protocol = create_app_state_sync_key_protocol(
        publish_protocol_message_to_device=_unreachable_publish,
        fanout_resolver=_Fanout(
            signal_device_sync=None,  # type: ignore[arg-type]
            get_current_credentials=lambda: None,
            logger=_LOGGER,
        ),
        get_current_credentials=lambda: None,
        logger=_LOGGER,
    )
    with pytest.raises(ValueError, match="requires registered identity"):
        await protocol.request_keys([b"\x01"])
    with pytest.raises(ValueError, match="requires registered identity"):
        await protocol.send_key_share("x@s.whatsapp.net", [])


async def _unreachable_publish(
    device_jid: str, protocol_message: dict[str, Any]
) -> WaMessagePublishResult:
    raise AssertionError("must not publish without identity")


class _Creds:
    def __init__(self, me_jid: str | None, me_lid: str | None) -> None:
        self.me_jid = me_jid
        self.me_lid = me_lid
