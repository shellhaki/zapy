"""Port of the dispatch-scoped cases in ``group-history-send.test.ts`` and
``outbound-stanza-shape.test.ts``, plus coordinator helper tests."""

from __future__ import annotations

from dataclasses import replace
from typing import Any, cast
from unittest.mock import AsyncMock

import pytest

from zapy._client.coordinators.message_dispatch import (
    WaGroupHistoryAudience,
    WaMessageDispatchCoordinator,
    WaMessageDispatchOptions,
    resolve_outbound_stanza_shape,
    restrict_group_history_targets,
)
from zapy._infra.log import create_noop_logger
from zapy._message.encode.content import (
    MessageDict,
    resolve_outbound_message_attrs,
)
from zapy._message.messaging import ServerClock
from zapy._transport.types import BinaryNode

GROUP = "120363000000000000@g.us"
ME = "5511777777777@s.whatsapp.net"
ALICE = "5511999999999@s.whatsapp.net"
BOB = "5511888888888@s.whatsapp.net"
CAROL = "5511666666666@s.whatsapp.net"


def _bundle_for(receivers: list[str]) -> MessageDict:
    return {
        "messageHistoryBundle": {
            "directPath": "/x",
            "messageHistoryMetadata": {"historyReceivers": list(receivers)},
        }
    }


def test_restrict_keeps_full_list_for_normal_message() -> None:
    participants = [ALICE, BOB, CAROL, ME]
    assert (
        restrict_group_history_targets({"conversation": "hi"}, participants, ME)
        == participants
    )


def test_restrict_narrows_bundle_to_receivers_plus_sender() -> None:
    targets = restrict_group_history_targets(
        _bundle_for([ALICE]), [ALICE, BOB, CAROL, ME], ME
    )
    assert targets == [ALICE, ME]


def test_restrict_ignores_receivers_who_left_the_group() -> None:
    dropped: list[list[str]] = []
    targets = restrict_group_history_targets(
        _bundle_for([ALICE, "5511000000000@s.whatsapp.net"]),
        [ALICE, BOB, ME],
        ME,
        lambda jids, _total: dropped.append(list(jids)),
    )
    assert targets == [ALICE, ME]
    assert dropped == [["5511000000000@s.whatsapp.net"]]


def test_restrict_matches_device_suffixed_receivers() -> None:
    targets = restrict_group_history_targets(
        _bundle_for(["5511999999999:4@s.whatsapp.net"]), [ALICE, BOB, ME], ME
    )
    assert targets == [ALICE, ME]


def test_restrict_throws_rather_than_broadcasting_when_nothing_matches() -> None:
    with pytest.raises(ValueError, match="no receivers in the group"):
        restrict_group_history_targets(_bundle_for([CAROL]), [ALICE, BOB], ME)


def test_restrict_throws_when_only_sender_is_left_to_address() -> None:
    with pytest.raises(ValueError, match="no receivers in the group"):
        restrict_group_history_targets(_bundle_for([CAROL]), [ALICE, BOB, ME], ME)


def test_restrict_throws_when_receivers_use_wrong_addressing_mode() -> None:
    with pytest.raises(ValueError, match="no receivers in the group"):
        restrict_group_history_targets(
            _bundle_for([ALICE]), ["111@lid", "222@lid"], "222@lid"
        )


def test_restrict_sees_through_ephemeral_wrapper() -> None:
    wrapped: MessageDict = {"ephemeralMessage": {"message": _bundle_for([ALICE])}}
    assert restrict_group_history_targets(wrapped, [ALICE, BOB, ME], ME) == [
        ALICE,
        ME,
    ]


_LIST_MESSAGE: MessageDict = {
    "listMessage": {
        "title": "menu",
        "buttonText": "open",
        "listType": 1,
        "sections": [{"title": "main", "rows": [{"title": "a", "rowId": "a"}]}],
    }
}


def _shape_of(message: MessageDict, is_group: bool) -> dict[str, str | None]:
    return resolve_outbound_stanza_shape(
        resolve_outbound_message_attrs(message), is_group
    )


def test_shape_keeps_direct_list_flat_next_to_biz_companion() -> None:
    assert _shape_of(_LIST_MESSAGE, False) == {"type": "text", "mediatype": None}


def test_shape_keeps_type_media_and_mediatype_list_on_group_list() -> None:
    assert _shape_of(_LIST_MESSAGE, True) == {"type": "media", "mediatype": "list"}


def test_shape_sees_group_list_through_ephemeral_wrapper() -> None:
    assert _shape_of({"ephemeralMessage": {"message": _LIST_MESSAGE}}, True) == {
        "type": "media",
        "mediatype": "list",
    }


def test_shape_keeps_group_buttons_message_flat() -> None:
    assert _shape_of({"buttonsMessage": {"contentText": "pick one"}}, True) == {
        "type": "text",
        "mediatype": None,
    }


def test_shape_tags_lottie_and_audio_stickers() -> None:
    sticker: MessageDict = {"stickerMessage": {"isLottie": True}}
    for is_group in (False, True):
        expected = {"type": "media", "mediatype": "sticker"}
        assert _shape_of({"lottieStickerMessage": {"message": sticker}}, is_group) == (
            expected
        )
        assert _shape_of({"audioStickerMessage": {"message": sticker}}, is_group) == (
            expected
        )
        assert (
            _shape_of(
                {
                    "ephemeralMessage": {
                        "message": {"audioStickerMessage": {"message": sticker}}
                    }
                },
                is_group,
            )
            == expected
        )


def test_shape_passes_through_message_without_biz_companion() -> None:
    assert _shape_of({"imageMessage": {}}, True) == {
        "type": "media",
        "mediatype": "image",
    }
    assert _shape_of({"conversation": "hi"}, False) == {
        "type": "text",
        "mediatype": None,
    }


def _make_coordinator(
    participants: list[str], me_jid: str = ME
) -> WaMessageDispatchCoordinator:
    group_metadata_cache = AsyncMock()
    group_metadata_cache.resolve_participant_users = AsyncMock(
        return_value=list(participants)
    )
    options = WaMessageDispatchOptions(
        logger=create_noop_logger(),
        group_metadata_cache=group_metadata_cache,
        app_state_sync_key_protocol=AsyncMock(),
        session_resolver=AsyncMock(),
        message_client=AsyncMock(),
        retry_tracker=AsyncMock(),
        signal_protocol=AsyncMock(),
        signal_store=AsyncMock(),
        session_store=AsyncMock(),
        identity_store=AsyncMock(),
        device_list_store=AsyncMock(),
        thread_store=AsyncMock(),
        chat_metadata_store=AsyncMock(),
        message_secret_store=AsyncMock(),
        get_current_credentials=lambda: AsyncMock(me_jid=me_jid, me_lid=None),
        resolve_privacy_token_node=AsyncMock(return_value=None),
        on_direct_message_sent=lambda _jid: None,
        server_clock=AsyncMock(spec=ServerClock),
    )
    return WaMessageDispatchCoordinator(options)


async def test_resolve_group_history_audience_splits_members() -> None:
    coordinator = _make_coordinator([ALICE, BOB, ME])
    audience = await coordinator.resolve_group_history_audience(
        GROUP, [ALICE, "5511000000000@s.whatsapp.net", ME]
    )
    assert isinstance(audience, WaGroupHistoryAudience)
    assert list(audience.history_receivers) == [ALICE]
    assert list(audience.non_history_receivers) == [BOB]
    assert list(audience.unknown_jids) == ["5511000000000@s.whatsapp.net"]
    assert audience.requested_self is True
    assert audience.addressing_mode == "pn"


async def test_resolve_group_history_audience_detects_lid_mode() -> None:
    coordinator = _make_coordinator(["111@lid", "222@lid"])
    audience = await coordinator.resolve_group_history_audience(
        GROUP, ["111@lid", "333@lid"]
    )
    assert audience.addressing_mode == "lid"
    assert list(audience.history_receivers) == ["111@lid"]
    assert list(audience.non_history_receivers) == ["222@lid"]
    assert list(audience.unknown_jids) == ["333@lid"]
    assert audience.requested_self is False


async def test_resolve_group_addressing_mode_defaults_to_pn() -> None:
    coordinator = _make_coordinator([ALICE, BOB])
    assert coordinator.resolve_group_addressing_mode([ALICE, BOB], GROUP) == "pn"
    assert coordinator.resolve_group_addressing_mode(["111@lid"], GROUP) == "lid"


async def test_resolve_sender_for_addressing_mode_normalizes() -> None:
    coordinator = _make_coordinator([ALICE])
    assert coordinator.resolve_sender_for_addressing_mode("pn", ME) == ME


async def test_generate_outgoing_message_id_shapes() -> None:
    coordinator = _make_coordinator([ALICE])
    web_id = await coordinator.generate_outgoing_message_id()
    assert web_id.startswith("3EB0")
    assert len(web_id) == 22

    coordinator._mobile_message_id_format = lambda: True
    mobile_id = await coordinator.generate_outgoing_message_id()
    assert len(mobile_id) == 32
    assert mobile_id.startswith("AC")
    assert mobile_id == mobile_id.upper()


async def test_with_resolved_message_id_keeps_and_generates() -> None:
    coordinator = _make_coordinator([ALICE])
    kept = await coordinator.with_resolved_message_id({"id": "  abc  "})
    assert kept["id"] == "abc"
    generated = await coordinator.with_resolved_message_id({})
    assert isinstance(generated["id"], str) and generated["id"].startswith("3EB0")


async def test_require_current_me_jid_raises_without_registration() -> None:
    coordinator = _make_coordinator([ALICE])
    object.__setattr__(
        coordinator,
        "_deps",
        replace(coordinator._deps, get_current_credentials=lambda: None),
    )
    with pytest.raises(ValueError, match="requires registered meJid"):
        coordinator._require_current_me_jid("sendMessage")


async def test_send_pipeline_methods_raise_not_implemented() -> None:
    coordinator = _make_coordinator([ALICE])
    with pytest.raises(NotImplementedError, match="not ported yet"):
        await coordinator.send_message(ALICE, "hi")
    with pytest.raises(NotImplementedError, match="not ported yet"):
        await coordinator.publish_message_node(BinaryNode(tag="message", attrs={}))
    with pytest.raises(NotImplementedError, match="not ported yet"):
        await coordinator.publish_status_message({"conversation": "hi"}, [ALICE])
    with pytest.raises(NotImplementedError, match="not ported yet"):
        await coordinator.publish_broadcast_list_message(
            "list@g.us", {"conversation": "hi"}, [ALICE]
        )


async def test_mutate_group_metadata_cache_delegates() -> None:
    coordinator = _make_coordinator([ALICE])
    event: Any = {"type": "group_event"}
    await coordinator.mutate_group_metadata_cache_from_group_event(event)
    cast(
        Any, coordinator._deps.group_metadata_cache.mutate_from_group_event
    ).assert_called_once()


async def test_sync_signal_session_rejects_group_server() -> None:
    coordinator = _make_coordinator([ALICE])
    with pytest.raises(ValueError, match="only direct chats"):
        await coordinator.sync_signal_session(GROUP)
