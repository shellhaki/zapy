"""Tests for ``zapy._transport.node.builders.message`` (no oracle test file)."""

from __future__ import annotations

import pytest

from zapy._transport.node.builders.message import (
    DirectMessageFanoutInput,
    EncryptedParticipant,
    GroupMessageFanoutInput,
    GroupRetryMessageInput,
    GroupSenderKeyMessageInput,
    build_button_addon_node,
    build_direct_message_fanout_node,
    build_group_retry_message_node,
    build_group_sender_key_message_node,
    build_meta_node,
)
from zapy._transport.types import BinaryNode

_CIPHER = b"\x01\x02"


def test_direct_fanout_builds_participant_enc_nodes() -> None:
    node = build_direct_message_fanout_node(
        DirectMessageFanoutInput(
            to="5511999999999@s.whatsapp.net",
            type="text",
            id="M1",
            participants=[
                EncryptedParticipant(
                    jid="5511999999999:2@s.whatsapp.net",
                    enc_type="msg",
                    ciphertext=_CIPHER,
                )
            ],
            mediatype="image",
            device_identity=b"\x09",
        )
    )
    assert node.tag == "message"
    assert node.attrs == {
        "to": "5511999999999@s.whatsapp.net",
        "type": "text",
        "id": "M1",
    }
    assert isinstance(node.content, list) and len(node.content) == 2
    participants = node.content[0]
    assert participants.tag == "participants"
    assert isinstance(participants.content, list)
    target = participants.content[0]
    assert target.tag == "to"
    assert target.attrs == {"jid": "5511999999999:2@s.whatsapp.net"}
    assert isinstance(target.content, list)
    enc = target.content[0]
    assert enc.tag == "enc"
    assert enc.attrs == {"v": "2", "type": "msg", "mediatype": "image"}
    assert enc.content == _CIPHER
    assert node.content[1].tag == "device-identity"


def test_direct_fanout_rejects_empty_participants() -> None:
    with pytest.raises(ValueError, match="at least one participant"):
        build_direct_message_fanout_node(
            DirectMessageFanoutInput(to="x@s.whatsapp.net", type="text")
        )


def test_direct_fanout_bare_viewer_gets_bare_to_node() -> None:
    node = build_direct_message_fanout_node(
        DirectMessageFanoutInput(
            to="status@broadcast",
            type="text",
            participants=[EncryptedParticipant(jid="viewer@s.whatsapp.net")],
        )
    )
    assert isinstance(node.content, list)
    participants = node.content[0]
    assert isinstance(participants.content, list)
    target = participants.content[0]
    assert target.tag == "to"
    assert target.content is None


def test_direct_fanout_rejects_half_encrypted_participant() -> None:
    with pytest.raises(ValueError, match="invalid encrypted participant payload"):
        build_direct_message_fanout_node(
            DirectMessageFanoutInput(
                to="x@s.whatsapp.net",
                type="text",
                participants=[
                    EncryptedParticipant(jid="y@s.whatsapp.net", enc_type="msg")
                ],
            )
        )


def test_direct_fanout_carries_phash_and_extra_attrs() -> None:
    node = build_direct_message_fanout_node(
        GroupMessageFanoutInput(
            to="120@g.us",
            type="text",
            id="M2",
            participants=[
                EncryptedParticipant(jid="a@lid", enc_type="pkmsg", ciphertext=b"q")
            ],
            phash="ph",
            addressing_mode="lid",
            bot_participants=[
                EncryptedParticipant(jid="bot@bot", enc_type="msg", ciphertext=b"b")
            ],
        )
    )
    assert node.attrs["phash"] == "ph"
    assert node.attrs["addressing_mode"] == "lid"
    assert isinstance(node.content, list) and len(node.content) == 2
    bot = node.content[1]
    assert bot.tag == "bot"
    assert isinstance(bot.content, list)
    assert bot.content[0].attrs == {"jid": "bot@bot"}


def test_group_sender_key_message_appends_skmsg() -> None:
    node = build_group_sender_key_message_node(
        GroupSenderKeyMessageInput(
            to="120@g.us",
            type="text",
            id="M3",
            participants=[
                EncryptedParticipant(jid="a@lid", enc_type="msg", ciphertext=b"q")
            ],
            group_ciphertext=b"\xde\xad",
            mediatype="video",
        )
    )
    assert isinstance(node.content, list) and len(node.content) == 2
    assert node.content[0].tag == "participants"
    skmsg = node.content[1]
    assert skmsg.tag == "enc"
    assert skmsg.attrs == {"v": "2", "type": "skmsg", "mediatype": "video"}
    assert skmsg.content == b"\xde\xad"


def test_group_retry_message_targets_requester_with_count() -> None:
    meta = build_meta_node({"key": "value"})
    node = build_group_retry_message_node(
        GroupRetryMessageInput(
            to="120@g.us",
            type="text",
            id="M4",
            requester_jid="a:5@lid",
            addressing_mode="lid",
            enc_type="pkmsg",
            ciphertext=b"r",
            retry_count=2,
            meta_node=meta,
        )
    )
    assert node.tag == "message"
    assert node.attrs == {
        "to": "120@g.us",
        "type": "text",
        "id": "M4",
        "participant": "a:5@lid",
        "addressing_mode": "lid",
    }
    assert isinstance(node.content, list) and len(node.content) == 2
    assert node.content[0] is meta
    enc = node.content[1]
    assert enc.attrs == {"v": "2", "type": "pkmsg", "count": "2"}
    assert enc.content == b"r"


def test_button_addon_node_covers_list_and_native_flows() -> None:
    list_node = build_button_addon_node("list")
    assert list_node.tag == "biz"
    assert isinstance(list_node.content, list)
    assert list_node.content[0].tag == "list"
    assert list_node.content[0].attrs == {"type": "product_list", "v": "2"}

    mixed = build_button_addon_node("interactive")
    assert isinstance(mixed.content, list)
    interactive = mixed.content[0]
    assert interactive.attrs == {"type": "native_flow", "v": "1"}
    assert isinstance(interactive.content, list)
    assert interactive.content[0].attrs == {"v": "9", "name": "mixed"}

    payment = build_button_addon_node("payment_info")
    assert isinstance(payment.content, list)
    assert isinstance(payment.content[0].content, list)
    assert payment.content[0].content[0].attrs == {"name": "payment_info"}


def test_meta_node_builds_bare_meta() -> None:
    node = build_meta_node({"edit": "7"})
    assert node == BinaryNode(tag="meta", attrs={"edit": "7"}, content=None)
