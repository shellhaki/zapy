"""Port of the ``buildMediaMessageContent`` sections of ``messaging.test.ts``."""

from __future__ import annotations

from typing import Any

import pytest

from zapy._infra.log import create_noop_logger
from zapy._message.encode.content import MessageDict
from zapy._message.messaging.messages import (
    WaBuildMessageContext,
    WaMediaMessageOptions,
    build_media_message_content,
)
from zapy._proto import WAProto_pb2

_LOGGER = create_noop_logger()


class _Clock:
    def __init__(self, now_ms: int) -> None:
        self._now_ms = now_ms

    def now_ms(self) -> int:
        return self._now_ms

    def now_seconds(self) -> int:
        return self._now_ms // 1_000


def _options(clock_ms: int = 1_700_000_000_000) -> WaMediaMessageOptions:
    return WaMediaMessageOptions(logger=_LOGGER, server_clock=_Clock(clock_ms))


async def test_builds_reaction_message_with_key_and_emoji() -> None:
    group_jid = "120363000000000000@g.us"
    built = await build_media_message_content(
        _options(),
        {
            "type": "reaction",
            "emoji": "🔥",
            "target": {
                "remoteJid": group_jid,
                "id": "STANZA1",
                "fromMe": False,
                "participant": "551199999999@s.whatsapp.net",
            },
            "senderTimestampMs": 1_700_000_000_000,
        },
        WaBuildMessageContext(to=group_jid),
    )
    reaction = built.message["reactionMessage"]
    assert reaction["key"] == {
        "remoteJid": group_jid,
        "fromMe": False,
        "id": "STANZA1",
        "participant": "551199999999@s.whatsapp.net",
    }
    assert reaction["text"] == "🔥"
    assert reaction["senderTimestampMs"] == 1_700_000_000_000

    revoke = await build_media_message_content(
        _options(),
        {
            "type": "reaction",
            "emoji": "",
            "target": {
                "remoteJid": "551122222222@s.whatsapp.net",
                "id": "STANZA1",
                "fromMe": True,
            },
        },
        WaBuildMessageContext(to="551122222222@s.whatsapp.net"),
    )
    assert revoke.message["reactionMessage"]["text"] == ""
    assert "participant" not in revoke.message["reactionMessage"]["key"]
    assert revoke.message["reactionMessage"]["key"]["fromMe"] is True

    with pytest.raises(ValueError, match="requires to in build context"):
        await build_media_message_content(
            _options(),
            {
                "type": "reaction",
                "emoji": "🔥",
                "target": {
                    "remoteJid": "551122222222@s.whatsapp.net",
                    "id": "STANZA1",
                    "fromMe": True,
                },
            },
        )


async def test_builds_revoke_protocol_message() -> None:
    chat_jid = "551122222222@s.whatsapp.net"
    own = await build_media_message_content(
        _options(),
        {
            "type": "revoke",
            "target": {"remoteJid": chat_jid, "id": "STANZA2", "fromMe": True},
        },
        WaBuildMessageContext(to=chat_jid),
    )
    revoke_type = WAProto_pb2.Message.ProtocolMessage.Type.Value("REVOKE")
    assert own.message["protocolMessage"]["type"] == revoke_type
    assert own.message["protocolMessage"]["key"] == {
        "remoteJid": chat_jid,
        "fromMe": True,
        "id": "STANZA2",
    }

    admin_revoke = await build_media_message_content(
        _options(),
        {
            "type": "revoke",
            "target": {
                "remoteJid": "120363000000000000@g.us",
                "id": "STANZA3",
                "fromMe": False,
                "participant": "551199999999@s.whatsapp.net",
            },
        },
        WaBuildMessageContext(to="120363000000000000@g.us"),
    )
    assert admin_revoke.message["protocolMessage"]["key"] == {
        "remoteJid": "120363000000000000@g.us",
        "fromMe": False,
        "id": "STANZA3",
        "participant": "551199999999@s.whatsapp.net",
    }

    with pytest.raises(ValueError, match="requires to in build context"):
        await build_media_message_content(
            _options(),
            {
                "type": "revoke",
                "target": {"remoteJid": chat_jid, "id": "X", "fromMe": True},
            },
        )


async def test_builds_pin_and_unpin_with_enum() -> None:
    chat_jid = "551122222222@s.whatsapp.net"
    pin = await build_media_message_content(
        _options(),
        {
            "type": "pin",
            "target": {"remoteJid": chat_jid, "id": "S1", "fromMe": True},
            "senderTimestampMs": 1_700_000_000_000,
        },
        WaBuildMessageContext(to=chat_jid),
    )
    pin_for_all = WAProto_pb2.Message.PinInChatMessage.Type.Value("PIN_FOR_ALL")
    assert pin.message["pinInChatMessage"]["type"] == pin_for_all
    assert pin.message["pinInChatMessage"]["senderTimestampMs"] == 1_700_000_000_000
    assert pin.message["pinInChatMessage"]["key"]["id"] == "S1"

    unpin = await build_media_message_content(
        _options(),
        {
            "type": "unpin",
            "target": {"remoteJid": chat_jid, "id": "S1", "fromMe": True},
        },
        WaBuildMessageContext(to=chat_jid),
    )
    unpin_for_all = WAProto_pb2.Message.PinInChatMessage.Type.Value("UNPIN_FOR_ALL")
    assert unpin.message["pinInChatMessage"]["type"] == unpin_for_all


async def test_builds_keep_and_unkeep_with_keep_type() -> None:
    chat_jid = "551122222222@s.whatsapp.net"
    keep = await build_media_message_content(
        _options(),
        {
            "type": "keep",
            "target": {"remoteJid": chat_jid, "id": "S3", "fromMe": True},
        },
        WaBuildMessageContext(to=chat_jid),
    )
    assert keep.message["keepInChatMessage"]["keepType"] == (
        WAProto_pb2.KeepType.Value("KEEP_FOR_ALL")
    )
    unkeep = await build_media_message_content(
        _options(),
        {
            "type": "unkeep",
            "target": {"remoteJid": chat_jid, "id": "S3", "fromMe": True},
        },
        WaBuildMessageContext(to=chat_jid),
    )
    assert unkeep.message["keepInChatMessage"]["keepType"] == (
        WAProto_pb2.KeepType.Value("UNDO_KEEP_FOR_ALL")
    )


async def test_builds_poll_creation_v3_for_single_select() -> None:
    chat_jid = "551122222222@s.whatsapp.net"
    single = await build_media_message_content(
        _options(),
        {
            "type": "poll",
            "name": "Sim ou nao?",
            "options": ["sim", "nao"],
            "selectableCount": 1,
        },
        WaBuildMessageContext(to=chat_jid),
    )
    assert single.message["pollCreationMessageV3"]["name"] == "Sim ou nao?"
    assert single.message["pollCreationMessageV3"]["selectableOptionsCount"] == 1
    assert "pollCreationMessage" not in single.message
    assert "pollCreationMessageV6" not in single.message
    assert single.message["pollCreationMessageV3"]["options"] == [
        {"optionName": "sim"},
        {"optionName": "nao"},
    ]

    multi = await build_media_message_content(
        _options(),
        {
            "type": "poll",
            "name": "Qual cor?",
            "options": ["azul", {"name": "verde"}, "vermelho"],
            "selectableCount": 2,
        },
        WaBuildMessageContext(to=chat_jid),
    )
    assert multi.message["pollCreationMessage"]["name"] == "Qual cor?"
    assert multi.message["pollCreationMessage"]["selectableOptionsCount"] == 2
    assert "pollCreationMessageV3" not in multi.message
    assert "pollCreationMessageV6" not in multi.message
    assert multi.message["pollCreationMessage"]["options"] == [
        {"optionName": "azul"},
        {"optionName": "verde"},
        {"optionName": "vermelho"},
    ]

    default_selectable = await build_media_message_content(
        _options(),
        {"type": "poll", "name": "default", "options": ["a", "b"]},
        WaBuildMessageContext(to=chat_jid),
    )
    assert (
        default_selectable.message["pollCreationMessageV3"]["selectableOptionsCount"]
        == 1
    )
    assert "pollCreationMessage" not in default_selectable.message

    with pytest.raises(ValueError, match="at least one option"):
        await build_media_message_content(
            _options(),
            {"type": "poll", "name": "X", "options": []},
            WaBuildMessageContext(to=chat_jid),
        )


async def test_builds_poll_v6_for_flags_and_drops_false_flags() -> None:
    chat_jid = "551122222222@s.whatsapp.net"
    add_option = await build_media_message_content(
        _options(),
        {
            "type": "poll",
            "name": "Sugestoes?",
            "options": ["a", "b"],
            "allowAddOption": True,
        },
        WaBuildMessageContext(to=chat_jid),
    )
    assert add_option.message["pollCreationMessageV6"]["name"] == "Sugestoes?"
    assert add_option.message["pollCreationMessageV6"]["selectableOptionsCount"] == 1
    assert add_option.message["pollCreationMessageV6"]["allowAddOption"] is True
    assert "hideParticipantName" not in add_option.message["pollCreationMessageV6"]
    assert "pollCreationMessageV3" not in add_option.message

    hidden = await build_media_message_content(
        _options(),
        {
            "type": "poll",
            "name": "Anonima",
            "options": ["a", "b", "c"],
            "selectableCount": 2,
            "hideParticipantName": True,
        },
        WaBuildMessageContext(to=chat_jid),
    )
    assert hidden.message["pollCreationMessageV6"]["selectableOptionsCount"] == 2
    assert hidden.message["pollCreationMessageV6"]["hideParticipantName"] is True
    assert "pollCreationMessage" not in hidden.message

    explicit_false = await build_media_message_content(
        _options(),
        {
            "type": "poll",
            "name": "Simples",
            "options": ["a", "b"],
            "allowAddOption": False,
            "hideParticipantName": False,
        },
        WaBuildMessageContext(to=chat_jid),
    )
    assert "pollCreationMessageV6" not in explicit_false.message
    assert "allowAddOption" not in explicit_false.message["pollCreationMessageV3"]
    assert "hideParticipantName" not in explicit_false.message["pollCreationMessageV3"]


async def test_builds_event_with_optional_location_and_fields() -> None:
    built = await build_media_message_content(
        _options(),
        {
            "type": "event",
            "name": "Reunião",
            "description": "Daily",
            "startTime": 1_700_000_000,
            "endTime": 1_700_003_600,
            "joinLink": "https://meet.example/abc",
            "extraGuestsAllowed": True,
            "location": {"latitude": -23.55, "longitude": -46.63, "name": "SP"},
        },
        WaBuildMessageContext(to="120363000000000000@g.us"),
    )
    event = built.message["eventMessage"]
    assert event["name"] == "Reunião"
    assert event["startTime"] == 1_700_000_000
    assert event["endTime"] == 1_700_003_600
    assert event["joinLink"] == "https://meet.example/abc"
    assert event["extraGuestsAllowed"] is True
    assert event["location"]["degreesLatitude"] == -23.55
    assert event["location"]["degreesLongitude"] == -46.63
    assert event["location"]["name"] == "SP"
    assert event["isCanceled"] is False


async def test_encrypts_poll_vote_with_addon_crypto() -> None:
    message_secret = bytes([7]) * 32
    built = await build_media_message_content(
        _options(),
        {
            "type": "poll-vote",
            "poll": {
                "id": "POLL_PARENT",
                "fromMe": False,
                "authorJid": "551100000000@s.whatsapp.net",
                "participant": "551100000000@s.whatsapp.net",
                "messageSecret": message_secret,
            },
            "selectedOptionNames": ["azul", "verde"],
            "senderTimestampMs": 1_700_000_000_000,
        },
        WaBuildMessageContext(
            to="551122222222@s.whatsapp.net",
            outgoing_stanza_id="OUT_VOTE",
            me_jid="551199999999@s.whatsapp.net",
        ),
    )
    vote = built.message["pollUpdateMessage"]
    assert vote is not None
    assert vote["senderTimestampMs"] == 1_700_000_000_000
    assert vote["pollCreationMessageKey"]["remoteJid"] == "551122222222@s.whatsapp.net"
    assert vote["pollCreationMessageKey"]["id"] == "POLL_PARENT"
    assert vote["pollCreationMessageKey"]["fromMe"] is False
    assert (
        vote["pollCreationMessageKey"]["participant"] == "551100000000@s.whatsapp.net"
    )
    assert isinstance(vote["vote"]["encPayload"], bytes)
    assert isinstance(vote["vote"]["encIv"], bytes)
    assert len(vote["vote"]["encIv"]) == 12

    with pytest.raises(ValueError, match="requires meJid"):
        await build_media_message_content(
            _options(),
            {
                "type": "poll-vote",
                "poll": {
                    "id": "P",
                    "fromMe": False,
                    "authorJid": "a",
                    "messageSecret": message_secret,
                },
                "selectedOptionNames": ["x"],
            },
            WaBuildMessageContext(to="x", outgoing_stanza_id="OUT"),
        )


async def test_encrypts_event_response_with_addon_crypto() -> None:
    message_secret = bytes([9]) * 32
    built = await build_media_message_content(
        _options(),
        {
            "type": "event-response",
            "event": {
                "id": "EVENT_PARENT",
                "fromMe": False,
                "authorJid": "551100000000@s.whatsapp.net",
                "participant": "551100000000@s.whatsapp.net",
                "messageSecret": message_secret,
            },
            "response": "going",
            "extraGuestCount": 2,
            "timestampMs": 1_700_000_000_000,
        },
        WaBuildMessageContext(
            to="120363000000000000@g.us",
            outgoing_stanza_id="OUT_RESP",
            me_jid="551199999999@s.whatsapp.net",
        ),
    )
    resp = built.message["encEventResponseMessage"]
    assert resp is not None
    assert resp["eventCreationMessageKey"]["remoteJid"] == "120363000000000000@g.us"
    assert resp["eventCreationMessageKey"]["id"] == "EVENT_PARENT"
    assert isinstance(resp["encPayload"], bytes)
    assert isinstance(resp["encIv"], bytes)
    assert len(resp["encIv"]) == 12


async def test_applies_server_clock_skew_for_default_timestamps() -> None:
    fixed_ms = 1_700_000_000_000
    options = WaMediaMessageOptions(logger=_LOGGER, server_clock=_Clock(fixed_ms))
    chat_jid = "551122222222@s.whatsapp.net"
    reaction = await build_media_message_content(
        options,
        {
            "type": "reaction",
            "emoji": "🔥",
            "target": {
                "remoteJid": chat_jid,
                "id": "STANZA_R",
                "fromMe": True,
            },
        },
        WaBuildMessageContext(to=chat_jid),
    )
    assert reaction.message["reactionMessage"]["senderTimestampMs"] == fixed_ms

    pin = await build_media_message_content(
        options,
        {
            "type": "pin",
            "target": {"remoteJid": chat_jid, "id": "STANZA_P", "fromMe": True},
        },
        WaBuildMessageContext(to=chat_jid),
    )
    assert pin.message["pinInChatMessage"]["senderTimestampMs"] == fixed_ms

    keep = await build_media_message_content(
        options,
        {
            "type": "keep",
            "target": {"remoteJid": chat_jid, "id": "STANZA_K", "fromMe": True},
        },
        WaBuildMessageContext(to=chat_jid),
    )
    assert keep.message["keepInChatMessage"]["timestampMs"] == fixed_ms


_ASSOCIATION_CHAT = "551122222222@s.whatsapp.net"

_USER_CONTEXT_INFO: dict[str, Any] = {
    "messageAssociation": {
        "associationType": 1,
        "parentMessageKey": {
            "remoteJid": _ASSOCIATION_CHAT,
            "fromMe": True,
            "id": "PARENT",
        },
    }
}

_TYPED_CASES: list[tuple[str, MessageDict, str, list[str]]] = [
    (
        "text",
        {"type": "text", "text": "hi"},
        "extendedTextMessage",
        ["extendedTextMessage"],
    ),
    (
        "reaction",
        {
            "type": "reaction",
            "emoji": "x",
            "target": {"remoteJid": _ASSOCIATION_CHAT, "id": "S1", "fromMe": True},
        },
        "reactionMessage",
        ["reactionMessage"],
    ),
    (
        "revoke",
        {
            "type": "revoke",
            "target": {"remoteJid": _ASSOCIATION_CHAT, "id": "S1", "fromMe": True},
        },
        "protocolMessage",
        ["protocolMessage"],
    ),
    (
        "pin",
        {
            "type": "pin",
            "target": {"remoteJid": _ASSOCIATION_CHAT, "id": "S1", "fromMe": True},
        },
        "pinInChatMessage",
        ["pinInChatMessage", "messageContextInfo"],
    ),
    (
        "keep",
        {
            "type": "keep",
            "target": {"remoteJid": _ASSOCIATION_CHAT, "id": "S1", "fromMe": True},
        },
        "keepInChatMessage",
        ["keepInChatMessage"],
    ),
    (
        "poll",
        {"type": "poll", "name": "p", "options": ["a", "b"], "selectableCount": 2},
        "pollCreationMessage",
        ["pollCreationMessage"],
    ),
    (
        "poll-vote",
        {
            "type": "poll-vote",
            "poll": {
                "id": "POLL",
                "fromMe": False,
                "authorJid": "551100000000@s.whatsapp.net",
                "messageSecret": bytes([7]) * 32,
            },
            "selectedOptionNames": ["a"],
        },
        "pollUpdateMessage",
        ["pollUpdateMessage"],
    ),
    (
        "event",
        {"type": "event", "name": "e", "startTime": 1_700_000_000},
        "eventMessage",
        ["eventMessage"],
    ),
    (
        "event-response",
        {
            "type": "event-response",
            "event": {
                "id": "EVENT",
                "fromMe": False,
                "authorJid": "551100000000@s.whatsapp.net",
                "messageSecret": bytes([9]) * 32,
            },
            "response": "going",
        },
        "encEventResponseMessage",
        ["encEventResponseMessage"],
    ),
]

_BUILD_CONTEXT = WaBuildMessageContext(
    to=_ASSOCIATION_CHAT,
    outgoing_stanza_id="OUT",
    me_jid="551199999999@s.whatsapp.net",
)


async def test_user_context_info_is_added_next_to_each_typed_message() -> None:
    for name, content, message_field, own_keys in _TYPED_CASES:
        plain = await build_media_message_content(_options(), content, _BUILD_CONTEXT)
        with_info = await build_media_message_content(
            _options(),
            {**content, "messageContextInfo": _USER_CONTEXT_INFO},
            _BUILD_CONTEXT,
        )
        assert sorted(plain.message.keys()) == sorted(own_keys), name
        assert (
            with_info.message["messageContextInfo"]["messageAssociation"]
            == _USER_CONTEXT_INFO["messageAssociation"]
        ), name
        assert sorted(with_info.message[message_field].keys()) == sorted(
            plain.message[message_field].keys()
        ), name
        assert "messageContextInfo" not in with_info.message[message_field], name


async def test_builder_context_info_wins_field_by_field() -> None:
    built = await build_media_message_content(
        _options(),
        {
            "type": "pin",
            "target": {
                "remoteJid": _ASSOCIATION_CHAT,
                "id": "S1",
                "fromMe": True,
            },
            "messageContextInfo": {
                **_USER_CONTEXT_INFO,
                "messageAddOnDurationInSecs": 5,
            },
        },
        WaBuildMessageContext(to=_ASSOCIATION_CHAT),
    )
    assert built.message["messageContextInfo"]["messageAddOnDurationInSecs"] == 86_400
    assert (
        built.message["messageContextInfo"]["messageAssociation"]
        == _USER_CONTEXT_INFO["messageAssociation"]
    )


async def test_raw_proto_message_and_context_info_are_untouched() -> None:
    raw: MessageDict = {
        "conversation": "hi",
        "messageContextInfo": _USER_CONTEXT_INFO,
    }
    built = await build_media_message_content(_options(), raw)
    assert built.message is raw


async def test_string_content_builds_conversation_and_invalid_raises() -> None:
    built = await build_media_message_content(_options(), "hello")
    assert built.message == {"conversation": "hello"}
    with pytest.raises(ValueError, match="invalid message content"):
        await build_media_message_content(
            _options(),
            ["not", "a", "message"],  # type: ignore[arg-type]
        )
