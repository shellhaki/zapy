"""Port of ``src/message/primitives/__tests__/*.test.ts`` plus ack-builder checks."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import aes_gcm_encrypt
from zapy._infra.log import create_noop_logger
from zapy._message.encode.content import MessageDict
from zapy._message.primitives.ack import (
    build_delivery_receipt_node,
    build_message_ack_node,
    build_retry_receipt_node,
    build_server_error_receipt_node,
    describe_ack_node,
    is_ack_or_receipt_node,
    is_negative_ack_node,
    is_retryable_negative_ack,
)
from zapy._message.primitives.incoming import (
    GroupSenderKeyCiphertext,
    SignalDecryptEnvelope,
    SignalProtocol,
    WaIncomingDecryptedPayloadEvent,
    WaIncomingMessageAckHandlerOptions,
    WaIncomingMessageEvent,
    WaIncomingUnavailableMessageEvent,
    build_recovered_incoming_event,
    handle_incoming_message_ack,
    resolve_unavailable_message_kind,
    resolve_web_message_info_author,
)
from zapy._message.primitives.media_retry import (
    MEDIA_RETRY_IV_SIZE,
    WaMediaRetryRequest,
    WaMediaRetryRequesterOptions,
    create_media_retry_requester,
    parse_media_retry_notification,
)
from zapy._message.primitives.peer_data_operation import (
    PeerDataOperationRequesterOptions,
    PeerDataOperationSendResult,
    PublishProtocolMessageOptions,
    create_peer_data_operation_requester,
)
from zapy._proto import WAProto_pb2
from zapy._signal.types import SignalAddress
from zapy._transport.types import BinaryNode
from zapy._util.bytes import encode_utf8_text

MESSAGE_ID = "3EB0RMR"
CHAT_JID = "5511999999999@s.whatsapp.net"
GROUP_JID = "120363000000000000@g.us"
ME_LID = "77770000:12@lid"


def _node(tag: str, attrs: dict[str, str], content: Any = None) -> BinaryNode:
    return BinaryNode(tag=tag, attrs=attrs, content=content)


def test_ack_or_receipt_classification() -> None:
    assert is_ack_or_receipt_node(_node("ack", {})) is True
    assert is_ack_or_receipt_node(_node("receipt", {})) is True
    assert is_ack_or_receipt_node(_node("message", {})) is False
    assert is_ack_or_receipt_node(_node("error", {})) is False


def test_negative_ack_classification() -> None:
    assert is_negative_ack_node(_node("error", {})) is True
    assert is_negative_ack_node(_node("ack", {"error": "500"})) is True
    assert is_negative_ack_node(_node("ack", {"type": "error"})) is True
    assert is_negative_ack_node(_node("ack", {"class": "error"})) is True
    assert is_negative_ack_node(_node("ack", {"class": "message"})) is False
    assert is_negative_ack_node(_node("receipt", {})) is False


def test_retryable_negative_ack() -> None:
    assert is_retryable_negative_ack(_node("ack", {"code": "408"})) is True
    assert is_retryable_negative_ack(_node("ack", {"code": "503"})) is True
    assert is_retryable_negative_ack(_node("ack", {"code": "400"})) is False
    assert is_retryable_negative_ack(_node("ack", {"type": "wait"})) is True
    assert is_retryable_negative_ack(_node("ack", {"type": "retry"})) is True
    assert is_retryable_negative_ack(_node("ack", {"type": "timeout"})) is True
    assert is_retryable_negative_ack(_node("ack", {})) is False


def test_describe_ack_node() -> None:
    assert (
        describe_ack_node(_node("ack", {"id": "1", "type": "message"}))
        == "tag=ack id=1 type=message"
    )
    assert "code=500" in describe_ack_node(
        _node("error", {"code": "500", "error": "x"})
    )


def test_build_message_ack_node() -> None:
    ack = build_message_ack_node(
        _node("message", {"type": "text", "participant": "a@s.whatsapp.net"}),
        id="m-1",
        to="g@g.us",
        from_="me@s.whatsapp.net",
    )
    assert ack.tag == "ack"
    assert ack.attrs == {
        "id": "m-1",
        "to": "g@g.us",
        "class": "message",
        "type": "text",
        "participant": "a@s.whatsapp.net",
        "from": "me@s.whatsapp.net",
    }


def test_build_delivery_receipt_node() -> None:
    plain = build_delivery_receipt_node(
        _node("message", {}), id="m-1", to="a@s.whatsapp.net"
    )
    assert (plain.tag, plain.attrs) == (
        "receipt",
        {"id": "m-1", "to": "a@s.whatsapp.net"},
    )
    grouped = build_delivery_receipt_node(
        _node("message", {"participant": "a@s.whatsapp.net"}), id="m-1", to=GROUP_JID
    )
    assert grouped.attrs["participant"] == "a@s.whatsapp.net"
    peer = build_delivery_receipt_node(
        _node("message", {"category": "peer"}), id="m-1", to="a@s.whatsapp.net"
    )
    assert peer.attrs["type"] == "peer_msg"


def test_build_retry_receipt_node() -> None:
    retry = build_retry_receipt_node(
        _node("message", {"t": "123"}), id="m-1", to="a@s.whatsapp.net"
    )
    assert retry.tag == "receipt"
    assert retry.attrs == {"id": "m-1", "to": "a@s.whatsapp.net", "type": "retry"}
    assert isinstance(retry.content, list)
    assert retry.content[0].tag == "retry"
    assert retry.content[0].attrs == {"count": "1", "id": "m-1", "t": "123"}
    custom = build_retry_receipt_node(
        _node("message", {}), id="m-1", to="a@s.whatsapp.net", retry_count=3
    )
    assert isinstance(custom.content, list)
    assert custom.content[0].attrs["count"] == "3"


def test_build_server_error_receipt_node() -> None:
    receipt = build_server_error_receipt_node(
        id="m-1",
        to="77770000@lid",
        encrypt_ciphertext=b"ct",
        encrypt_iv=b"iv0123456789"[:12],
        rmr_jid=CHAT_JID,
        rmr_from_me=False,
    )
    assert receipt.tag == "receipt"
    assert receipt.attrs["type"] == "server-error"
    assert isinstance(receipt.content, list)
    assert receipt.content[0].tag == "encrypt"
    assert receipt.content[1].tag == "rmr"
    assert receipt.content[1].attrs == {"jid": CHAT_JID, "from_me": "false"}


def _encrypted_message_node() -> BinaryNode:
    return _node(
        "message",
        {"id": "msg-1", "from": "551100000000@s.whatsapp.net", "t": "123"},
        [_node("enc", {"type": "msg"}, content=bytes([1, 2, 3]))],
    )


def _padded_plaintext(message: WAProto_pb2.Message) -> bytes:
    encoded = message.SerializeToString()
    return bytes(encoded) + bytes([1])


class _DecryptingProtocol:
    def __init__(self, message: WAProto_pb2.Message) -> None:
        self._plaintext = _padded_plaintext(message)

    async def decrypt_message(
        self, address: SignalAddress, envelope: SignalDecryptEnvelope
    ) -> bytes:
        return self._plaintext


def _decrypting_options(
    emitted: list[WaIncomingMessageEvent],
    message: WAProto_pb2.Message | None = None,
    get_me_jid: Any = None,
    get_me_lid: Any = None,
) -> WaIncomingMessageAckHandlerOptions:
    protocol: SignalProtocol = _DecryptingProtocol(
        message or WAProto_pb2.Message(conversation="hi")
    )
    return WaIncomingMessageAckHandlerOptions(
        logger=create_noop_logger(),
        send_node=_noop_send,
        get_me_jid=get_me_jid,
        get_me_lid=get_me_lid,
        signal_protocol=protocol,
        emit_incoming_message=emitted.append,
    )


async def _noop_send(node: BinaryNode) -> None:
    return None


async def test_decrypt_failure_delegated_suppresses_receipt() -> None:
    sent: list[BinaryNode] = []
    failures: list[tuple[Any, Any]] = []

    async def send_node(node: BinaryNode) -> None:
        sent.append(node)

    async def on_decrypt_failure(context: Any, error: Any) -> bool:
        failures.append((context, error))
        return True

    class _Failing:
        async def decrypt_message(
            self, address: SignalAddress, envelope: SignalDecryptEnvelope
        ) -> bytes:
            raise ValueError("decrypt failed")

    handled = await handle_incoming_message_ack(
        _encrypted_message_node(),
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=send_node,
            signal_protocol=_Failing(),
            on_decrypt_failure=on_decrypt_failure,
        ),
    )
    assert handled is True
    assert len(failures) == 1
    assert failures[0][0].stanza_id == "msg-1"
    assert failures[0][0].from_ == "551100000000@s.whatsapp.net"
    assert failures[0][0].t == "123"
    assert "decrypt failed" in str(failures[0][1])
    assert sent == []


async def test_1_1_message_strips_device_into_sender_device() -> None:
    emitted: list[WaIncomingMessageEvent] = []
    handled = await handle_incoming_message_ack(
        _node(
            "message",
            {"id": "msg-dev", "from": "5511999999999:12@s.whatsapp.net", "t": "123"},
            [_node("enc", {"type": "msg"}, content=bytes([1]))],
        ),
        _decrypting_options(emitted),
    )
    assert handled is True
    assert len(emitted) == 1
    key = emitted[0].key
    assert key is not None
    assert key.remote_jid == "5511999999999@s.whatsapp.net"
    assert key.sender_device == 12
    assert key.is_group is False
    assert key.participant is None


async def test_self_sent_1_1_uses_recipient_as_chat() -> None:
    emitted: list[WaIncomingMessageEvent] = []
    await handle_incoming_message_ack(
        _node(
            "message",
            {
                "id": "msg-self",
                "from": "5511999999999:12@s.whatsapp.net",
                "recipient": "5511888888888@s.whatsapp.net",
                "t": "123",
            },
            [_node("enc", {"type": "msg"}, content=bytes([1]))],
        ),
        _decrypting_options(
            emitted, get_me_jid=lambda: "5511999999999:2@s.whatsapp.net"
        ),
    )
    assert len(emitted) == 1
    key = emitted[0].key
    assert key is not None
    assert key.from_me is True
    assert key.remote_jid == "5511888888888@s.whatsapp.net"
    assert key.sender_device == 12
    assert key.participant is None


async def test_self_sent_resolves_chat_from_device_sent_destination() -> None:
    emitted: list[WaIncomingMessageEvent] = []
    nested: MessageDict = {
        "deviceSentMessage": {
            "destinationJid": "5511888888888@s.whatsapp.net",
            "message": {"conversation": "hi from my phone"},
        }
    }
    protocol: SignalProtocol = _DecryptingProtocol(_dict_to_proto_message(nested))
    await handle_incoming_message_ack(
        _node(
            "message",
            {"id": "msg-dsm", "from": "5511999999999:12@s.whatsapp.net", "t": "123"},
            [_node("enc", {"type": "msg"}, content=bytes([1]))],
        ),
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=_noop_send,
            get_me_jid=lambda: "5511999999999@s.whatsapp.net",
            signal_protocol=protocol,
            emit_incoming_message=emitted.append,
        ),
    )
    assert len(emitted) == 1
    key = emitted[0].key
    assert key is not None
    assert key.from_me is True
    assert key.remote_jid == "5511888888888@s.whatsapp.net"


def _dict_to_proto_message(data: MessageDict) -> WAProto_pb2.Message:
    message = WAProto_pb2.Message()
    conversation = data.get("conversation")
    if isinstance(conversation, str):
        message.conversation = conversation
    device_sent = data.get("deviceSentMessage")
    if isinstance(device_sent, dict):
        nested = device_sent.get("message")
        if isinstance(nested, dict) and isinstance(nested.get("conversation"), str):
            message.deviceSentMessage.destinationJid = str(
                device_sent.get("destinationJid", "")
            )
            message.deviceSentMessage.message.conversation = str(nested["conversation"])
    return message


async def test_peer_1_1_message_stays_from_me_false() -> None:
    emitted: list[WaIncomingMessageEvent] = []
    await handle_incoming_message_ack(
        _node(
            "message",
            {"id": "msg-peer", "from": "5511888888888:3@s.whatsapp.net", "t": "123"},
            [_node("enc", {"type": "msg"}, content=bytes([1]))],
        ),
        _decrypting_options(emitted, get_me_jid=lambda: "5511999999999@s.whatsapp.net"),
    )
    assert len(emitted) == 1
    key = emitted[0].key
    assert key is not None
    assert key.from_me is False
    assert key.remote_jid == "5511888888888@s.whatsapp.net"


async def test_group_message_carries_device_on_participant() -> None:
    emitted: list[WaIncomingMessageEvent] = []
    handled = await handle_incoming_message_ack(
        _node(
            "message",
            {
                "id": "msg-grp",
                "from": GROUP_JID,
                "participant": "5511999999999:7@s.whatsapp.net",
                "t": "123",
            },
            [_node("enc", {"type": "msg"}, content=bytes([1]))],
        ),
        _decrypting_options(emitted),
    )
    assert handled is True
    assert len(emitted) == 1
    key = emitted[0].key
    assert key is not None
    assert key.remote_jid == GROUP_JID
    assert key.is_group is True
    assert key.participant == "5511999999999@s.whatsapp.net"
    assert key.sender_device == 7


def test_recovered_self_group_message_self_author() -> None:
    event = build_recovered_incoming_event(
        {
            "key": {"remoteJid": GROUP_JID, "fromMe": True, "id": "ID-0"},
            "message": {"conversation": "hello"},
            "messageTimestamp": 1700000000,
            "originalSelfAuthorUserJidString": "133300000000000@lid",
        },
        "5511999999999:2@s.whatsapp.net",
    )
    assert event.key is not None
    assert event.key.from_me is True
    assert event.key.is_group is True
    assert event.key.participant == "133300000000000@lid"
    assert event.raw_node is not None
    assert event.raw_node.attrs["participant"] == "133300000000000@lid"


def test_recovered_self_group_message_falls_back_to_me() -> None:
    event = build_recovered_incoming_event(
        {
            "key": {"remoteJid": GROUP_JID, "fromMe": True, "id": "ID-1"},
            "message": {"conversation": "hello"},
        },
        "5511999999999:2@s.whatsapp.net",
    )
    assert event.key is not None
    assert event.key.participant == "5511999999999@s.whatsapp.net"


def test_recovered_self_group_message_keeps_explicit_participant() -> None:
    event = build_recovered_incoming_event(
        {
            "key": {
                "remoteJid": GROUP_JID,
                "fromMe": True,
                "id": "ID-2",
                "participant": "5511777777777@s.whatsapp.net",
            },
            "originalSelfAuthorUserJidString": "133300000000000@lid",
        },
        "5511999999999:2@s.whatsapp.net",
    )
    assert event.key is not None
    assert event.key.participant == "5511777777777@s.whatsapp.net"


def test_recovered_self_1_1_keeps_participant_unset() -> None:
    event = build_recovered_incoming_event(
        {
            "key": {
                "remoteJid": "5511888888888@s.whatsapp.net",
                "fromMe": True,
                "id": "ID-3",
            },
            "message": {"conversation": "hello"},
            "originalSelfAuthorUserJidString": "133300000000000@lid",
        },
        "5511999999999:2@s.whatsapp.net",
    )
    assert event.key is not None
    assert event.key.participant is None


def test_resolve_web_message_info_author_prefers_top_level() -> None:
    assert (
        resolve_web_message_info_author(
            {
                "key": {
                    "remoteJid": GROUP_JID,
                    "fromMe": True,
                    "id": "x",
                    "participant": "old@lid",
                },
                "participant": "new@lid",
            },
            "me@lid",
        )
        == "new@lid"
    )


async def test_view_once_unavailable_acks_with_typed_event() -> None:
    sent: list[BinaryNode] = []
    unavailable: list[WaIncomingUnavailableMessageEvent] = []

    async def send_node(node: BinaryNode) -> None:
        sent.append(node)

    handled = await handle_incoming_message_ack(
        _node(
            "message",
            {
                "id": "msg-vou",
                "from": "53979165777985@lid",
                "type": "media",
                "notify": "vini",
                "sender_pn": "5511982905991@s.whatsapp.net",
                "t": "1781885732",
            },
            [
                _node("reporting", {}, [_node("reporting_tag", {}, bytes([1]))]),
                _node("unavailable", {"type": "view_once"}),
            ],
        ),
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=send_node,
            get_me_jid=lambda: "5511999999999@s.whatsapp.net",
            emit_unavailable_message=unavailable.append,
        ),
    )
    assert handled is True
    assert len(unavailable) == 1
    event = unavailable[0]
    assert event.kind == "view_once"
    assert event.resend_requested is False
    assert event.key is not None
    assert event.key.remote_jid == "53979165777985@lid"
    assert event.key.id == "msg-vou"
    assert event.key.from_me is False
    assert event.push_name == "vini"
    assert event.timestamp_seconds == 1781885732
    assert len(sent) == 1
    assert sent[0].tag == "ack"
    assert sent[0].attrs["class"] == "message"
    assert sent[0].attrs["id"] == "msg-vou"
    assert sent[0].attrs["to"] == "53979165777985@lid"
    assert sent[0].attrs["type"] == "media"


async def test_unavailable_requests_placeholder_resend() -> None:
    sent: list[BinaryNode] = []
    unavailable: list[WaIncomingUnavailableMessageEvent] = []
    resend_contexts: list[Any] = []

    def _record_resend(context: Any) -> bool:
        resend_contexts.append(context)
        return True

    async def send_node(node: BinaryNode) -> None:
        sent.append(node)

    handled = await handle_incoming_message_ack(
        _node(
            "message",
            {
                "id": "msg-fanout",
                "from": GROUP_JID,
                "participant": "5511777777777:3@s.whatsapp.net",
                "type": "text",
                "t": "1781885732",
            },
            [_node("unavailable", {})],
        ),
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=send_node,
            get_me_jid=lambda: "5511999999999@s.whatsapp.net",
            request_placeholder_resend=_record_resend,
            emit_unavailable_message=unavailable.append,
        ),
    )
    assert handled is True
    assert len(resend_contexts) == 1
    assert resend_contexts[0].stanza_id == "msg-fanout"
    assert resend_contexts[0].t == "1781885732"
    assert len(unavailable) == 1
    assert unavailable[0].kind == "other"
    assert unavailable[0].resend_requested is True
    assert len(sent) == 1
    assert sent[0].tag == "ack"


async def test_bot_fanout_placeholder_kind() -> None:
    unavailable: list[WaIncomingUnavailableMessageEvent] = []
    await handle_incoming_message_ack(
        _node(
            "message",
            {"id": "msg-bot", "from": "5511777777777@s.whatsapp.net", "type": "text"},
            [_node("unavailable", {}), _node("bot", {"biz_bot": "1"})],
        ),
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=_noop_send,
            request_placeholder_resend=lambda context: False,
            emit_unavailable_message=unavailable.append,
        ),
    )
    assert len(unavailable) == 1
    assert unavailable[0].kind == "bot"


async def _classify_unavailable(
    unavailable_attrs: dict[str, str], extra: list[BinaryNode] | None = None
) -> WaIncomingUnavailableMessageEvent:
    unavailable: list[WaIncomingUnavailableMessageEvent] = []
    children = [_node("unavailable", unavailable_attrs)] + list(extra or [])
    await handle_incoming_message_ack(
        _node(
            "message",
            {"id": "msg-u", "from": "5511777777777@s.whatsapp.net", "type": "text"},
            children,
        ),
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=_noop_send,
            request_placeholder_resend=lambda context: False,
            emit_unavailable_message=unavailable.append,
        ),
    )
    assert len(unavailable) == 1
    return unavailable[0]


async def test_unavailable_kind_matrix() -> None:
    assert (await _classify_unavailable({"type": "sender_drop"})).kind == "sender_drop"
    assert (
        await _classify_unavailable(
            {"type": "sender_drop"}, [_node("bot", {"biz_bot": "1"})]
        )
    ).kind == "bot"
    assert (
        await _classify_unavailable({"type": "sender_drop", "hosted": "true"})
    ).kind == "hosted"
    assert (await _classify_unavailable({"type": "hosted"})).kind == "other"
    assert resolve_unavailable_message_kind(_node("message", {})) is None


async def test_decrypt_failure_falls_back_to_retry_receipt() -> None:
    sent: list[BinaryNode] = []

    async def send_node(node: BinaryNode) -> None:
        sent.append(node)

    class _Failing:
        async def decrypt_message(
            self, address: SignalAddress, envelope: SignalDecryptEnvelope
        ) -> bytes:
            raise ValueError("decrypt failed")

    handled = await handle_incoming_message_ack(
        _encrypted_message_node(),
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(), send_node=send_node, signal_protocol=_Failing()
        ),
    )
    assert handled is True
    assert len(sent) == 1
    assert sent[0].tag == "receipt"
    assert sent[0].attrs["id"] == "msg-1"
    assert sent[0].attrs["to"] == "551100000000@s.whatsapp.net"
    assert sent[0].attrs["type"] == "retry"


async def test_decrypted_payload_handed_before_decode() -> None:
    payloads: list[WaIncomingDecryptedPayloadEvent] = []
    emitted: list[WaIncomingMessageEvent] = []
    plaintext = _padded_plaintext(WAProto_pb2.Message(conversation="hi"))
    handled = await handle_incoming_message_ack(
        _encrypted_message_node(),
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=_noop_send,
            signal_protocol=_DecryptingProtocol(WAProto_pb2.Message(conversation="hi")),
            emit_incoming_message=emitted.append,
            emit_decrypted_payload=lambda build: payloads.append(build()),
        ),
    )
    assert handled is True
    assert len(payloads) == 1
    assert payloads[0].plaintext == plaintext[:-1]
    assert payloads[0].enc_type == "msg"
    assert payloads[0].enc_index == 0
    assert payloads[0].stanza_id == "msg-1"
    assert payloads[0].chat_jid == "551100000000@s.whatsapp.net"
    assert len(emitted) == 1


async def test_undecodable_payload_still_handed_over() -> None:
    payloads: list[WaIncomingDecryptedPayloadEvent] = []
    emitted: list[WaIncomingMessageEvent] = []
    undecodable = bytes([0x0A, 0x7F, 0x01])

    class _Raw:
        async def decrypt_message(
            self, address: SignalAddress, envelope: SignalDecryptEnvelope
        ) -> bytes:
            return undecodable

    await handle_incoming_message_ack(
        _encrypted_message_node(),
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=_noop_send,
            signal_protocol=_Raw(),
            emit_incoming_message=emitted.append,
            emit_decrypted_payload=lambda build: payloads.append(build()),
        ),
    )
    assert len(payloads) == 1
    assert payloads[0].plaintext == undecodable[:-1]
    assert len(emitted) == 0


async def test_each_enc_reports_own_index() -> None:
    payloads: list[WaIncomingDecryptedPayloadEvent] = []
    emitted: list[WaIncomingMessageEvent] = []
    node = _node(
        "message",
        {"id": "msg-multi", "from": "551100000000@s.whatsapp.net", "t": "123"},
        [
            _node("enc", {"type": "pkmsg"}, content=bytes([1])),
            _node("enc", {"type": "msg"}, content=bytes([2])),
        ],
    )
    await handle_incoming_message_ack(
        node,
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=_noop_send,
            signal_protocol=_DecryptingProtocol(WAProto_pb2.Message(conversation="hi")),
            emit_incoming_message=emitted.append,
            emit_decrypted_payload=lambda build: payloads.append(build()),
        ),
    )
    assert [(item.enc_index, item.enc_type) for item in payloads] == [
        (0, "pkmsg"),
        (1, "msg"),
    ]


async def test_throwing_observer_does_not_cause_retry() -> None:
    emitted: list[WaIncomingMessageEvent] = []
    unhandled: list[Any] = []

    def _raise_observer(build: Any) -> None:
        raise ValueError("observer blew up")

    handled = await handle_incoming_message_ack(
        _encrypted_message_node(),
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=_noop_send,
            signal_protocol=_DecryptingProtocol(WAProto_pb2.Message(conversation="hi")),
            emit_incoming_message=emitted.append,
            emit_unhandled_stanza=unhandled.append,
            emit_decrypted_payload=_raise_observer,
        ),
    )
    assert handled is True
    assert len(emitted) == 1
    assert unhandled == []


async def test_observer_cannot_mutate_delivered_message() -> None:
    emitted: list[WaIncomingMessageEvent] = []

    def _wipe(build: Any) -> None:
        build().plaintext = b"\x00"

    await handle_incoming_message_ack(
        _encrypted_message_node(),
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=_noop_send,
            signal_protocol=_DecryptingProtocol(WAProto_pb2.Message(conversation="hi")),
            emit_incoming_message=emitted.append,
            emit_decrypted_payload=_wipe,
        ),
    )
    assert len(emitted) == 1
    assert emitted[0].message == {"conversation": "hi"}


async def test_payload_builder_copies_each_call() -> None:
    emitted: list[WaIncomingMessageEvent] = []
    built: list[WaIncomingDecryptedPayloadEvent] = []

    def _collect_twice(build: Any) -> None:
        built.append(build())
        built.append(build())

    await handle_incoming_message_ack(
        _encrypted_message_node(),
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=_noop_send,
            signal_protocol=_DecryptingProtocol(WAProto_pb2.Message(conversation="hi")),
            emit_incoming_message=emitted.append,
            emit_decrypted_payload=_collect_twice,
        ),
    )
    assert len(built) == 2
    assert built[0].plaintext == built[1].plaintext


async def test_sender_username_handle() -> None:
    emitted: list[WaIncomingMessageEvent] = []
    await handle_incoming_message_ack(
        _node(
            "message",
            {
                "id": "msg-un",
                "from": "5511999999999:12@s.whatsapp.net",
                "username": "@joao",
                "t": "123",
            },
            [_node("enc", {"type": "msg"}, content=bytes([1]))],
        ),
        _decrypting_options(emitted),
    )
    assert len(emitted) == 1
    key = emitted[0].key
    assert key is not None
    assert key.sender_username == "joao"
    assert key.recipient_username is None


async def test_group_prefers_participant_username() -> None:
    emitted: list[WaIncomingMessageEvent] = []
    await handle_incoming_message_ack(
        _node(
            "message",
            {
                "id": "msg-grp-un",
                "from": "123456@g.us",
                "participant": "5511999999999:3@s.whatsapp.net",
                "username": "ignored",
                "participant_username": "joao",
                "t": "123",
            },
            [_node("enc", {"type": "msg"}, content=bytes([1]))],
        ),
        _decrypting_options(emitted),
    )
    assert len(emitted) == 1
    key = emitted[0].key
    assert key is not None
    assert key.sender_username == "joao"


async def test_self_sent_carries_peer_handle() -> None:
    emitted: list[WaIncomingMessageEvent] = []
    await handle_incoming_message_ack(
        _node(
            "message",
            {
                "id": "msg-self-un",
                "from": "5511999999999:12@s.whatsapp.net",
                "recipient": "5511888888888@s.whatsapp.net",
                "username": "me.handle",
                "peer_recipient_username": "joao",
                "t": "123",
            },
            [_node("enc", {"type": "msg"}, content=bytes([1]))],
        ),
        _decrypting_options(
            emitted, get_me_jid=lambda: "5511999999999:2@s.whatsapp.net"
        ),
    )
    assert len(emitted) == 1
    key = emitted[0].key
    assert key is not None
    assert key.from_me is True
    assert key.remote_jid == "5511888888888@s.whatsapp.net"
    assert key.recipient_username == "joao"
    assert key.sender_username is None


def _encs_node(from_jid: str, enc_types: list[str]) -> BinaryNode:
    attrs: dict[str, str] = {"id": "msg-encs", "from": from_jid, "t": "123"}
    if from_jid == GROUP_JID:
        attrs["participant"] = "551100000000@s.whatsapp.net"
    return _node(
        "message",
        attrs,
        [_node("enc", {"type": kind}, content=bytes([1])) for kind in enc_types],
    )


class _ScriptedDecrypt:
    def __init__(self, script: list[Any]) -> None:
        self._script = script
        self.calls = 0

    async def decrypt_message(
        self, address: SignalAddress, envelope: SignalDecryptEnvelope
    ) -> bytes:
        outcome = self._script[self.calls]
        self.calls += 1
        if isinstance(outcome, Exception):
            raise outcome
        return bytes(outcome)


class _ScriptedSenderKey:
    def __init__(self, script: list[Any]) -> None:
        self._script = script
        self.calls = 0

    async def decrypt_group_message(self, payload: GroupSenderKeyCiphertext) -> bytes:
        outcome = self._script[self.calls]
        self.calls += 1
        if isinstance(outcome, Exception):
            raise outcome
        return bytes(outcome)

    async def process_sender_key_distribution_payload(
        self, group_id: str, sender: SignalAddress, payload: bytes
    ) -> None:
        return None


async def _run_encs_scenario(
    node: BinaryNode, signal_script: list[Any], sender_key_script: list[Any]
) -> dict[str, Any]:
    sent: list[BinaryNode] = []
    signal = _ScriptedDecrypt(signal_script)
    sender_key = _ScriptedSenderKey(sender_key_script)

    async def send_node(item: BinaryNode) -> None:
        sent.append(item)

    await handle_incoming_message_ack(
        node,
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=send_node,
            signal_protocol=signal,
            sender_key_manager=sender_key,
        ),
    )
    return {
        "retries": [item for item in sent if item.attrs.get("type") == "retry"],
        "deliveries": [
            item for item in sent if item.tag == "receipt" and "type" not in item.attrs
        ],
        "signal_calls": signal.calls,
        "sender_key_calls": sender_key.calls,
    }


async def test_group_pkmsg_ok_skmsg_fails_sends_retry() -> None:
    result = await _run_encs_scenario(
        _encs_node(GROUP_JID, ["pkmsg", "skmsg"]),
        [_padded_plaintext(WAProto_pb2.Message(conversation="hi"))],
        [ValueError("missing sender key")],
    )
    assert len(result["retries"]) == 1
    assert len(result["deliveries"]) == 0
    assert result["retries"][0].attrs["id"] == "msg-encs"
    assert result["retries"][0].attrs["to"] == GROUP_JID


async def test_no_decrypt_sends_retry() -> None:
    pairwise = await _run_encs_scenario(
        _encs_node("551100000000@s.whatsapp.net", ["msg"]), [ValueError("mac")], []
    )
    assert len(pairwise["retries"]) == 1
    assert len(pairwise["deliveries"]) == 0
    grouped = await _run_encs_scenario(
        _encs_node(GROUP_JID, ["pkmsg", "skmsg"]),
        [ValueError("mac")],
        [ValueError("mac")],
    )
    assert len(grouped["retries"]) == 1
    assert len(grouped["deliveries"]) == 0


async def test_retry_reports_skmsg_failure_first() -> None:
    failures: list[Any] = []
    skmsg_error = ValueError("missing sender key")

    async def on_decrypt_failure(context: Any, error: Any) -> bool:
        failures.append(error)
        return True

    await handle_incoming_message_ack(
        _encs_node(GROUP_JID, ["pkmsg", "skmsg"]),
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=_noop_send,
            signal_protocol=_ScriptedDecrypt([ValueError("mac")]),
            sender_key_manager=_ScriptedSenderKey([skmsg_error]),
            on_decrypt_failure=on_decrypt_failure,
        ),
    )
    assert failures == [skmsg_error]


async def test_1_1_partial_decrypt_sends_no_retry() -> None:
    result = await _run_encs_scenario(
        _encs_node("551100000000@s.whatsapp.net", ["msg", "msg"]),
        [
            _padded_plaintext(WAProto_pb2.Message(conversation="hi")),
            ValueError("mac"),
        ],
        [],
    )
    assert result["signal_calls"] == 2
    assert len(result["retries"]) == 0
    assert len(result["deliveries"]) == 1


async def test_all_decrypt_sends_standard_receipt_only() -> None:
    result = await _run_encs_scenario(
        _encs_node(GROUP_JID, ["pkmsg", "skmsg"]),
        [_padded_plaintext(WAProto_pb2.Message(conversation="hi"))],
        [_padded_plaintext(WAProto_pb2.Message(conversation="hi"))],
    )
    assert result["signal_calls"] == 1
    assert result["sender_key_calls"] == 1
    assert len(result["retries"]) == 0
    assert len(result["deliveries"]) == 1


async def test_group_skmsg_ok_pkmsg_fails_sends_no_retry() -> None:
    result = await _run_encs_scenario(
        _encs_node(GROUP_JID, ["pkmsg", "skmsg"]),
        [ValueError("mac")],
        [_padded_plaintext(WAProto_pb2.Message(conversation="hi"))],
    )
    assert result["sender_key_calls"] == 1
    assert len(result["retries"]) == 0
    assert len(result["deliveries"]) == 1


async def test_duplicate_failure_still_sends_retry() -> None:
    result = await _run_encs_scenario(
        _encs_node("551100000000@s.whatsapp.net", ["msg"]),
        [ValueError("duplicate")],
        [],
    )
    assert len(result["retries"]) == 1
    assert len(result["deliveries"]) == 0


def _distribution_payload() -> bytes:
    return bytes([1, 2, 3])


async def test_sender_key_distribution_only_is_not_emitted() -> None:
    emitted: list[WaIncomingMessageEvent] = []
    await handle_incoming_message_ack(
        _encrypted_message_node(),
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=_noop_send,
            signal_protocol=_DecryptingProtocol(
                _dict_to_distribution_message(
                    {
                        "senderKeyDistributionMessage": {
                            "groupId": GROUP_JID,
                            "axolotlSenderKeyDistributionMessage": (
                                _distribution_payload()
                            ),
                        },
                        "messageContextInfo": {},
                    }
                )
            ),
            sender_key_manager=_ScriptedSenderKey([]),
            emit_incoming_message=emitted.append,
        ),
    )
    assert len(emitted) == 0


def _dict_to_distribution_message(data: MessageDict) -> WAProto_pb2.Message:
    message = WAProto_pb2.Message()
    distribution = data.get("senderKeyDistributionMessage")
    if isinstance(distribution, dict):
        message.senderKeyDistributionMessage.groupId = str(
            distribution.get("groupId", "")
        )
        payload = distribution.get("axolotlSenderKeyDistributionMessage", b"")
        assert isinstance(payload, (bytes, bytearray))
        message.senderKeyDistributionMessage.axolotlSenderKeyDistributionMessage = (
            bytes(payload)
        )
    fast = data.get("fastRatchetKeySenderKeyDistributionMessage")
    if isinstance(fast, dict):
        message.fastRatchetKeySenderKeyDistributionMessage.groupId = str(
            fast.get("groupId", "")
        )
        payload = fast.get("axolotlSenderKeyDistributionMessage", b"")
        assert isinstance(payload, (bytes, bytearray))
        fast_message = message.fastRatchetKeySenderKeyDistributionMessage
        fast_message.axolotlSenderKeyDistributionMessage = bytes(payload)
    if isinstance(data.get("messageContextInfo"), dict):
        message.messageContextInfo.SetInParent()
    sticker = data.get("stickerMessage")
    if isinstance(sticker, dict):
        message.stickerMessage.SetInParent()
    return message


async def test_fast_ratchet_distribution_only_is_not_emitted() -> None:
    emitted: list[WaIncomingMessageEvent] = []
    await handle_incoming_message_ack(
        _encrypted_message_node(),
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=_noop_send,
            signal_protocol=_DecryptingProtocol(
                _dict_to_distribution_message(
                    {
                        "fastRatchetKeySenderKeyDistributionMessage": {
                            "groupId": GROUP_JID,
                            "axolotlSenderKeyDistributionMessage": (
                                _distribution_payload()
                            ),
                        },
                        "messageContextInfo": {},
                    }
                )
            ),
            sender_key_manager=_ScriptedSenderKey([]),
            emit_incoming_message=emitted.append,
        ),
    )
    assert len(emitted) == 0


async def test_distribution_with_content_is_emitted() -> None:
    emitted: list[WaIncomingMessageEvent] = []
    await handle_incoming_message_ack(
        _encrypted_message_node(),
        WaIncomingMessageAckHandlerOptions(
            logger=create_noop_logger(),
            send_node=_noop_send,
            signal_protocol=_DecryptingProtocol(
                _dict_to_distribution_message(
                    {
                        "senderKeyDistributionMessage": {
                            "groupId": GROUP_JID,
                            "axolotlSenderKeyDistributionMessage": (
                                _distribution_payload()
                            ),
                        },
                        "messageContextInfo": {},
                        "stickerMessage": {},
                    }
                )
            ),
            sender_key_manager=_ScriptedSenderKey([]),
            emit_incoming_message=emitted.append,
        ),
    )
    assert len(emitted) == 1
    assert emitted[0].message is not None
    assert "stickerMessage" in emitted[0].message


async def test_context_only_message_is_emitted() -> None:
    emitted: list[WaIncomingMessageEvent] = []
    await handle_incoming_message_ack(
        _encrypted_message_node(),
        _decrypting_options(emitted, WAProto_pb2.Message()),
    )
    assert len(emitted) == 1


def _media_key() -> bytes:
    return bytes([7]) * 32


class _StubCredentials:
    def __init__(self, me_lid: str | None) -> None:
        self.me_lid = me_lid
        self.me_jid: str | None = None


def _requester(sent: list[BinaryNode], **kwargs: Any) -> Any:
    logger = create_noop_logger()

    async def send_node(node: BinaryNode) -> None:
        sent.append(node)

    # The requester only reads ``me_lid``/``me_jid`` off the credentials.
    def get_credentials() -> Any:
        return _StubCredentials(ME_LID)

    return create_media_retry_requester(
        WaMediaRetryRequesterOptions(
            logger=logger,
            send_node=send_node,
            get_current_credentials=get_credentials,
            **kwargs,
        )
    )


def _notification_node(
    payload: WAProto_pb2.MediaRetryNotification, stanza_id: str = MESSAGE_ID
) -> BinaryNode:
    iv = bytes([3]) * MEDIA_RETRY_IV_SIZE
    key = hkdf(
        _media_key(), None, encode_utf8_text("WhatsApp Media Retry Notification"), 32
    )
    ciphertext = aes_gcm_encrypt(
        key, iv, payload.SerializeToString(), encode_utf8_text(stanza_id)
    )
    return _node(
        "notification",
        {"id": stanza_id, "from": ME_LID, "type": "mediaretry"},
        [
            _node(
                "encrypt",
                {},
                [
                    _node("enc_p", {}, ciphertext),
                    _node("enc_iv", {}, iv),
                ],
            )
        ],
    )


def _find_child(node: BinaryNode, tag: str) -> BinaryNode | None:
    if not isinstance(node.content, list):
        return None
    for child in node.content:
        if child.tag == tag:
            return child
    return None


async def _wait_for_sends(sent: list[BinaryNode], count: int) -> None:
    while len(sent) < count:
        await asyncio.sleep(0)


async def test_media_reupload_builds_server_error_receipt() -> None:
    sent: list[BinaryNode] = []
    requester = _requester(sent)
    pending = asyncio.ensure_future(
        requester.request(
            WaMediaRetryRequest(
                message_id=MESSAGE_ID,
                chat_jid=CHAT_JID,
                media_key=_media_key(),
                from_me=False,
            )
        )
    )
    await _wait_for_sends(sent, 1)
    assert len(sent) == 1
    receipt = sent[0]
    assert receipt.tag == "receipt"
    assert receipt.attrs["type"] == "server-error"
    assert receipt.attrs["id"] == MESSAGE_ID
    assert receipt.attrs["to"] == "77770000@lid"
    encrypt = _find_child(receipt, "encrypt")
    assert encrypt is not None
    enc_p = _find_child(encrypt, "enc_p")
    enc_iv = _find_child(encrypt, "enc_iv")
    assert enc_p is not None
    assert enc_iv is not None
    assert isinstance(enc_p.content, bytes)
    assert isinstance(enc_iv.content, bytes)
    assert len(enc_iv.content) == MEDIA_RETRY_IV_SIZE
    rmr = _find_child(receipt, "rmr")
    assert rmr is not None
    assert rmr.attrs["jid"] == CHAT_JID
    assert rmr.attrs["from_me"] == "false"
    assert "participant" not in rmr.attrs
    requester.handle_notification(
        _notification_node(
            WAProto_pb2.MediaRetryNotification(
                stanzaId=MESSAGE_ID,
                result=WAProto_pb2.MediaRetryNotification.ResultType.Value("SUCCESS"),
                directPath="/v/x",
            )
        )
    )
    await pending


async def test_media_reupload_names_author_on_groups() -> None:
    sent: list[BinaryNode] = []
    requester = _requester(sent)
    pending = asyncio.ensure_future(
        requester.request(
            WaMediaRetryRequest(
                message_id=MESSAGE_ID,
                chat_jid=GROUP_JID,
                media_key=_media_key(),
                from_me=True,
                participant="5511888888888:5@s.whatsapp.net",
            )
        )
    )
    await _wait_for_sends(sent, 1)
    rmr = _find_child(sent[0], "rmr")
    assert rmr is not None
    assert rmr.attrs["jid"] == GROUP_JID
    assert rmr.attrs["from_me"] == "true"
    assert rmr.attrs["participant"] == "5511888888888@s.whatsapp.net"
    requester.handle_notification(
        _notification_node(
            WAProto_pb2.MediaRetryNotification(
                stanzaId=MESSAGE_ID,
                result=WAProto_pb2.MediaRetryNotification.ResultType.Value("SUCCESS"),
                directPath="/v/x",
            )
        )
    )
    await pending


async def test_media_reupload_resolves_fresh_direct_path() -> None:
    sent: list[BinaryNode] = []
    requester = _requester(sent)
    pending = asyncio.ensure_future(
        requester.request(
            WaMediaRetryRequest(
                message_id=MESSAGE_ID,
                chat_jid=CHAT_JID,
                media_key=_media_key(),
                from_me=False,
            )
        )
    )
    await _wait_for_sends(sent, 1)
    requester.handle_notification(
        _notification_node(
            WAProto_pb2.MediaRetryNotification(
                stanzaId=MESSAGE_ID,
                result=WAProto_pb2.MediaRetryNotification.ResultType.Value("SUCCESS"),
                directPath="/v/t62.7118-24/reuploaded",
            )
        )
    )
    result = await pending
    assert result.result == "success"
    assert result.result_code == WAProto_pb2.MediaRetryNotification.ResultType.Value(
        "SUCCESS"
    )
    assert result.direct_path == "/v/t62.7118-24/reuploaded"


async def test_media_reupload_error_form_settles_with_code() -> None:
    sent: list[BinaryNode] = []
    requester = _requester(sent)
    pending = asyncio.ensure_future(
        requester.request(
            WaMediaRetryRequest(
                message_id=MESSAGE_ID,
                chat_jid=CHAT_JID,
                media_key=_media_key(),
                from_me=False,
            )
        )
    )
    await _wait_for_sends(sent, 1)
    requester.handle_notification(
        _node(
            "notification",
            {"id": MESSAGE_ID, "from": ME_LID, "type": "mediaretry"},
            [
                _node(
                    "error",
                    {
                        "code": str(
                            WAProto_pb2.MediaRetryNotification.ResultType.Value(
                                "NOT_FOUND"
                            )
                        )
                    },
                )
            ],
        )
    )
    result = await pending
    assert result.message_id == MESSAGE_ID
    assert result.result == "not_found"
    assert result.result_code == WAProto_pb2.MediaRetryNotification.ResultType.Value(
        "NOT_FOUND"
    )


async def test_media_reupload_not_found_without_reject() -> None:
    sent: list[BinaryNode] = []
    requester = _requester(sent)
    pending = asyncio.ensure_future(
        requester.request(
            WaMediaRetryRequest(
                message_id=MESSAGE_ID,
                chat_jid=CHAT_JID,
                media_key=_media_key(),
                from_me=False,
            )
        )
    )
    await _wait_for_sends(sent, 1)
    requester.handle_notification(
        _notification_node(
            WAProto_pb2.MediaRetryNotification(
                stanzaId=MESSAGE_ID,
                result=WAProto_pb2.MediaRetryNotification.ResultType.Value("NOT_FOUND"),
            )
        )
    )
    result = await pending
    assert result.result == "not_found"
    assert result.direct_path is None


async def test_media_reupload_error_form_decryption_error() -> None:
    sent: list[BinaryNode] = []
    requester = _requester(sent)
    pending = asyncio.ensure_future(
        requester.request(
            WaMediaRetryRequest(
                message_id=MESSAGE_ID,
                chat_jid=CHAT_JID,
                media_key=_media_key(),
                from_me=False,
            )
        )
    )
    await _wait_for_sends(sent, 1)
    requester.handle_notification(
        _node(
            "notification",
            {"id": MESSAGE_ID, "from": ME_LID, "type": "mediaretry"},
            [
                _node(
                    "error",
                    {
                        "code": str(
                            WAProto_pb2.MediaRetryNotification.ResultType.Value(
                                "DECRYPTION_ERROR"
                            )
                        )
                    },
                )
            ],
        )
    )
    result = await pending
    assert result.result == "decryption_error"


async def test_media_reupload_rejects_on_stanza_mismatch() -> None:
    sent: list[BinaryNode] = []
    requester = _requester(sent)
    pending = asyncio.ensure_future(
        requester.request(
            WaMediaRetryRequest(
                message_id=MESSAGE_ID,
                chat_jid=CHAT_JID,
                media_key=_media_key(),
                from_me=False,
            )
        )
    )
    await _wait_for_sends(sent, 1)
    requester.handle_notification(
        _notification_node(
            WAProto_pb2.MediaRetryNotification(
                stanzaId="SOMEOTHERID",
                result=WAProto_pb2.MediaRetryNotification.ResultType.Value("SUCCESS"),
                directPath="/v/x",
            )
        )
    )
    with pytest.raises(ValueError, match="stanza id mismatch"):
        await pending


async def test_media_reupload_joins_duplicate_request() -> None:
    sent: list[BinaryNode] = []
    requester = _requester(sent)
    payload = WaMediaRetryRequest(
        message_id=MESSAGE_ID, chat_jid=CHAT_JID, media_key=_media_key(), from_me=False
    )
    first = asyncio.ensure_future(requester.request(payload))
    await _wait_for_sends(sent, 1)
    second = asyncio.ensure_future(requester.request(payload))
    requester.handle_notification(
        _notification_node(
            WAProto_pb2.MediaRetryNotification(
                stanzaId=MESSAGE_ID,
                result=WAProto_pb2.MediaRetryNotification.ResultType.Value("SUCCESS"),
                directPath="/v/x",
            )
        )
    )
    assert await first == await second
    assert len(sent) == 1


async def test_media_reupload_timeout() -> None:
    sent: list[BinaryNode] = []
    requester = _requester(sent, default_timeout_ms=5)
    with pytest.raises(ValueError, match="media reupload timeout"):
        await requester.request(
            WaMediaRetryRequest(
                message_id=MESSAGE_ID,
                chat_jid=CHAT_JID,
                media_key=_media_key(),
                from_me=False,
            )
        )


async def test_media_reupload_pending_bounded() -> None:
    sent: list[BinaryNode] = []
    requester = _requester(sent, max_pending=1)
    first = asyncio.ensure_future(
        requester.request(
            WaMediaRetryRequest(
                message_id=MESSAGE_ID,
                chat_jid=CHAT_JID,
                media_key=_media_key(),
                from_me=False,
            )
        )
    )
    rejection = asyncio.ensure_future(_expect_evicted(first))
    await _wait_for_sends(sent, 1)
    second = asyncio.ensure_future(
        requester.request(
            WaMediaRetryRequest(
                message_id="OTHERMSG",
                chat_jid=CHAT_JID,
                media_key=_media_key(),
                from_me=False,
            )
        )
    )
    await _wait_for_sends(sent, 2)
    await rejection
    requester.handle_notification(
        _notification_node(
            WAProto_pb2.MediaRetryNotification(
                stanzaId="OTHERMSG",
                result=WAProto_pb2.MediaRetryNotification.ResultType.Value("SUCCESS"),
                directPath="/v/x",
            ),
            "OTHERMSG",
        )
    )
    assert (await second).result == "success"


async def _expect_evicted(pending: Any) -> None:
    with pytest.raises(ValueError, match="evicted"):
        await pending


def test_media_reupload_unmatched_notification_ignored() -> None:
    sent: list[BinaryNode] = []
    requester = _requester(sent)
    requester.handle_notification(
        _notification_node(
            WAProto_pb2.MediaRetryNotification(
                stanzaId=MESSAGE_ID,
                result=WAProto_pb2.MediaRetryNotification.ResultType.Value("SUCCESS"),
            )
        )
    )
    requester.handle_notification(_node("notification", {"type": "mediaretry"}))


async def test_media_reupload_requires_paired_session() -> None:
    sent: list[BinaryNode] = []

    async def send_node(node: BinaryNode) -> None:
        sent.append(node)

    requester = create_media_retry_requester(
        WaMediaRetryRequesterOptions(
            logger=create_noop_logger(),
            send_node=send_node,
            get_current_credentials=lambda: None,
        )
    )
    with pytest.raises(ValueError, match="paired session"):
        await requester.request(
            WaMediaRetryRequest(
                message_id=MESSAGE_ID,
                chat_jid=CHAT_JID,
                media_key=_media_key(),
                from_me=False,
            )
        )
    assert sent == []


def _parser_notification(iv: bytes) -> BinaryNode:
    return _node(
        "notification",
        {
            "id": "3EB0AAA",
            "from": "5511999999999@s.whatsapp.net",
            "type": "mediaretry",
            "participant": "5511888888888@s.whatsapp.net",
        },
        [
            _node(
                "encrypt",
                {},
                [
                    _node("enc_p", {}, bytes([9, 9, 9])),
                    _node("enc_iv", {}, iv),
                ],
            )
        ],
    )


def test_parse_media_retry_encrypted_payload() -> None:
    parsed = parse_media_retry_notification(_parser_notification(bytes(12)))
    assert parsed is not None
    assert parsed.message_id == "3EB0AAA"
    assert parsed.from_ == "5511999999999@s.whatsapp.net"
    assert parsed.error_code is None
    assert parsed.ciphertext == bytes([9, 9, 9])
    assert parsed.iv is not None
    assert len(parsed.iv) == 12


def test_parse_media_retry_error_form() -> None:
    parsed = parse_media_retry_notification(
        _node(
            "notification",
            {"id": "3EB0BBB", "type": "mediaretry"},
            [_node("error", {"code": "2"})],
        )
    )
    assert parsed is not None
    assert parsed.error_code == 2
    assert parsed.ciphertext is None


def test_parse_media_retry_rejects_bad_iv() -> None:
    assert parse_media_retry_notification(_parser_notification(bytes(16))) is None


def test_parse_media_retry_rejects_missing_fields() -> None:
    assert (
        parse_media_retry_notification(
            _node(
                "notification", {"type": "mediaretry"}, [_node("error", {"code": "2"})]
            )
        )
        is None
    )
    assert (
        parse_media_retry_notification(
            _node("notification", {"id": "3EB0CCC", "type": "mediaretry"})
        )
        is None
    )
    assert (
        parse_media_retry_notification(
            _node(
                "notification",
                {"id": "3EB0DDD", "type": "mediaretry"},
                [_node("error", {})],
            )
        )
        is None
    )


def test_parse_media_retry_rejects_empty_payload() -> None:
    assert (
        parse_media_retry_notification(
            _node(
                "notification",
                {"id": MESSAGE_ID, "type": "mediaretry"},
                [
                    _node(
                        "encrypt",
                        {},
                        [
                            _node("enc_p", {}, b""),
                            _node("enc_iv", {}, bytes(MEDIA_RETRY_IV_SIZE)),
                        ],
                    )
                ],
            )
        )
        is None
    )


class _PdoCredentials:
    def __init__(self, me_jid: str) -> None:
        self.me_jid: str | None = me_jid
        self.me_lid: str | None = None


class _PdoHarness:
    def __init__(
        self, default_timeout_ms: int = 5_000, max_pending: int | None = None
    ) -> None:
        self.published: list[dict[str, Any]] = []
        self.listeners: list[Any] = []
        self._counter = 0

        def get_credentials() -> Any:
            return _PdoCredentials("5511920387975:0@s.whatsapp.net")

        options = PeerDataOperationRequesterOptions(
            logger=create_noop_logger(),
            publish_protocol_message_to_device=self._publish,
            get_current_credentials=get_credentials,
            generate_outgoing_message_id=self._next_id,
            subscribe_to_protocol_message=self._subscribe,
            default_timeout_ms=default_timeout_ms,
            max_pending=max_pending,
        )
        self.requester = create_peer_data_operation_requester(options)

    async def _publish(
        self,
        device_jid: str,
        protocol_message: MessageDict,
        options: PublishProtocolMessageOptions,
    ) -> Any:
        message_id = options.id if options.id is not None else f"auto-{self._counter}"
        self._counter += 1
        self.published.append(
            {
                "device_jid": device_jid,
                "protocol_message": protocol_message,
                "id": message_id,
            }
        )
        return _PublishedRef(message_id)

    async def _next_id(self) -> str:
        message_id = f"msg-{self._counter}"
        self._counter += 1
        return message_id

    def _subscribe(self, handler: Any) -> Any:
        self.listeners.append(handler)

        def unsubscribe() -> None:
            self.listeners.remove(handler)

        return unsubscribe

    def emit_protocol(self, event: Any) -> None:
        for listener in list(self.listeners):
            listener(event)

    async def wait_for_published(self, count: int) -> None:
        while len(self.published) < count:
            await asyncio.sleep(0)

    def emit_response(self, stanza_id: Any, results: list[Any] | None = None) -> None:
        self.emit_protocol(
            {
                "rawNode": {"tag": "message", "attrs": {}},
                "key": {
                    "remoteJid": "",
                    "id": stanza_id or "",
                    "fromMe": False,
                    "isGroup": False,
                    "isBroadcast": False,
                    "isNewsletter": False,
                    "senderDevice": 0,
                },
                "protocolMessage": {
                    "type": WAProto_pb2.Message.ProtocolMessage.Type.Value(
                        "PEER_DATA_OPERATION_REQUEST_RESPONSE_MESSAGE"
                    ),
                    "peerDataOperationRequestResponseMessage": {
                        "stanzaId": stanza_id,
                        "peerDataOperationResult": list(results or []),
                    },
                },
            }
        )


class _PublishedRef:
    def __init__(self, message_id: str) -> None:
        self.id = message_id


async def _flush() -> None:
    for _ in range(10):
        await asyncio.sleep(0)


async def test_pdo_request_resolves_on_matching_response() -> None:
    harness = _PdoHarness()
    request_type = WAProto_pb2.Message.PeerDataOperationRequestType.Value(
        "PLACEHOLDER_MESSAGE_RESEND"
    )
    promise = asyncio.ensure_future(
        harness.requester.request(
            request_type,
            {
                "placeholderMessageResendRequest": [
                    {
                        "messageKey": {
                            "remoteJid": "123@s.whatsapp.net",
                            "fromMe": False,
                            "id": "orig-1",
                        }
                    }
                ]
            },
        )
    )
    await harness.wait_for_published(1)
    assert len(harness.published) == 1
    sent = harness.published[0]
    assert sent["device_jid"] == "5511920387975@s.whatsapp.net"
    assert sent["protocol_message"][
        "type"
    ] == WAProto_pb2.Message.ProtocolMessage.Type.Value(
        "PEER_DATA_OPERATION_REQUEST_MESSAGE"
    )
    request_message = sent["protocol_message"]["peerDataOperationRequestMessage"]
    assert request_message["peerDataOperationRequestType"] == request_type
    assert len(request_message["placeholderMessageResendRequest"]) == 1
    harness.emit_response(
        sent["id"],
        [
            {
                "placeholderMessageResendResponse": {
                    "webMessageInfoBytes": bytes([1, 2, 3])
                }
            }
        ],
    )
    results = await promise
    assert len(results) == 1
    assert results[0]["placeholderMessageResendResponse"][
        "webMessageInfoBytes"
    ] == bytes([1, 2, 3])


async def test_pdo_request_times_out() -> None:
    harness = _PdoHarness(default_timeout_ms=20)
    with pytest.raises(ValueError, match="timed out"):
        await harness.requester.request(
            WAProto_pb2.Message.PeerDataOperationRequestType.Value(
                "HISTORY_SYNC_ON_DEMAND"
            ),
            {"historySyncOnDemandRequest": {"chatJid": "a@s.whatsapp.net"}},
        )


async def test_pdo_request_per_call_timeout() -> None:
    harness = _PdoHarness(default_timeout_ms=5_000)
    with pytest.raises(ValueError, match="timed out"):
        await harness.requester.request(
            WAProto_pb2.Message.PeerDataOperationRequestType.Value("UPLOAD_STICKER"),
            {"requestStickerReupload": [{"fileSha256": "abc"}]},
            timeout_ms=25,
        )


async def test_pdo_ignores_irrelevant_messages() -> None:
    harness = _PdoHarness(default_timeout_ms=40)
    promise = asyncio.ensure_future(
        harness.requester.request(
            WAProto_pb2.Message.PeerDataOperationRequestType.Value(
                "GENERATE_LINK_PREVIEW"
            ),
            {"requestUrlPreview": [{"url": "https://example.com"}]},
        )
    )
    harness.emit_protocol(
        {
            "rawNode": {"tag": "message", "attrs": {}},
            "key": {},
            "protocolMessage": {
                "type": WAProto_pb2.Message.ProtocolMessage.Type.Value(
                    "APP_STATE_SYNC_KEY_REQUEST"
                )
            },
        }
    )
    harness.emit_response(None, [])
    harness.emit_response("unrelated-id", [])
    with pytest.raises(ValueError, match="timed out"):
        await promise


async def test_pdo_concurrent_requests_correlate() -> None:
    harness = _PdoHarness()
    upload_type = WAProto_pb2.Message.PeerDataOperationRequestType.Value(
        "UPLOAD_STICKER"
    )
    promise_a = asyncio.ensure_future(
        harness.requester.request(
            upload_type, {"requestStickerReupload": [{"fileSha256": "a"}]}
        )
    )
    promise_b = asyncio.ensure_future(
        harness.requester.request(
            upload_type, {"requestStickerReupload": [{"fileSha256": "b"}]}
        )
    )
    await harness.wait_for_published(2)
    assert harness.published[0]["id"] != harness.published[1]["id"]
    harness.emit_response(
        harness.published[1]["id"], [{"stickerMessage": {"fileSha256": bytes([0xBB])}}]
    )
    harness.emit_response(
        harness.published[0]["id"], [{"stickerMessage": {"fileSha256": bytes([0xAA])}}]
    )
    res_a, res_b = await asyncio.gather(promise_a, promise_b)
    assert res_a[0]["stickerMessage"]["fileSha256"] == bytes([0xAA])
    assert res_b[0]["stickerMessage"]["fileSha256"] == bytes([0xBB])


async def test_pdo_send_returns_message_id() -> None:
    harness = _PdoHarness()
    result = await harness.requester.send(
        WAProto_pb2.Message.PeerDataOperationRequestType.Value(
            "PLACEHOLDER_MESSAGE_RESEND"
        ),
        {
            "placeholderMessageResendRequest": [
                {
                    "messageKey": {
                        "remoteJid": "1@s.whatsapp.net",
                        "fromMe": False,
                        "id": "x",
                    }
                }
            ]
        },
    )
    assert isinstance(result, PeerDataOperationSendResult)
    assert result.message_id == harness.published[0]["id"]


async def test_pdo_bounded_map_evicts_oldest() -> None:
    harness = _PdoHarness(default_timeout_ms=5_000, max_pending=2)
    upload_type = WAProto_pb2.Message.PeerDataOperationRequestType.Value(
        "UPLOAD_STICKER"
    )
    promise_a = asyncio.ensure_future(
        harness.requester.request(
            upload_type, {"requestStickerReupload": [{"fileSha256": "a"}]}
        )
    )
    promise_b = asyncio.ensure_future(
        harness.requester.request(
            upload_type, {"requestStickerReupload": [{"fileSha256": "b"}]}
        )
    )
    promise_c = asyncio.ensure_future(
        harness.requester.request(
            upload_type, {"requestStickerReupload": [{"fileSha256": "c"}]}
        )
    )
    with pytest.raises(ValueError, match="evicted"):
        await promise_a
    harness.emit_response(harness.published[1]["id"], [])
    harness.emit_response(harness.published[2]["id"], [])
    res_b, res_c = await asyncio.gather(promise_b, promise_c)
    assert res_b == []
    assert res_c == []
