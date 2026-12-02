"""Port of the presence/chatstate/email/abprops/offline/business builder tests."""

from __future__ import annotations

import pytest

from zapy._transport.node.builders.abprops import build_get_ab_props_iq
from zapy._transport.node.builders.business import (
    BuildCoverPhotoDeleteInput,
    BuildCoverPhotoUpdateInput,
    WaBusinessHours,
    WaBusinessHoursConfig,
    WaBusinessWebsite,
    WaEditBusinessProfileInput,
    build_cover_photo_iq,
    build_edit_business_profile_iq,
    build_get_business_profile_iq,
    build_get_business_usync_query_node,
    build_get_verified_name_iq,
)
from zapy._transport.node.builders.chatstate import (
    BuildChatstateNodeInput,
    build_chatstate_node,
)
from zapy._transport.node.builders.device import build_remove_companion_device_iq
from zapy._transport.node.builders.email import (
    WA_EMAIL_CONTEXTS,
    WA_EMAIL_TAGS,
    WA_EMAIL_XMLNS,
    BuildRequestEmailVerificationCodeInput,
    build_confirm_email_iq,
    build_get_email_iq,
    build_request_email_verification_code_iq,
    build_set_email_iq,
    build_verify_email_code_iq,
)
from zapy._transport.node.builders.media import build_media_conn_iq
from zapy._transport.node.builders.offline import build_offline_batch_node
from zapy._transport.node.builders.passive import build_passive_mode_iq_node
from zapy._transport.node.builders.presence import (
    BuildPresenceNodeInput,
    BuildPresenceSubscribeNodeInput,
    build_presence_node,
    build_presence_subscribe_node,
)
from zapy._transport.node.builders.tos import (
    build_tos_query_iq,
    build_tos_update_iq,
    parse_tos_query_response,
)
from zapy._transport.types import BinaryNode


def test_presence_and_offline_build_lightweight_nodes() -> None:
    presence = build_presence_node(
        BuildPresenceNodeInput(type="unavailable", name="Vinicius")
    )
    assert presence == BinaryNode(
        tag="presence", attrs={"type": "unavailable", "name": "Vinicius"}
    )

    batch = build_offline_batch_node(200)
    assert batch.tag == "ib"
    assert isinstance(batch.content, list)
    assert batch.content[0] == BinaryNode(tag="offline_batch", attrs={"count": "200"})


def test_chatstate_composes_states_and_rejects_bad_jids() -> None:
    composing = build_chatstate_node(
        BuildChatstateNodeInput(jid="5511999999999@s.whatsapp.net", state="composing")
    )
    assert composing == BinaryNode(
        tag="chatstate",
        attrs={"to": "5511999999999@s.whatsapp.net"},
        content=[BinaryNode(tag="composing", attrs={})],
    )

    recording = build_chatstate_node(
        BuildChatstateNodeInput(
            jid="5511999999999@s.whatsapp.net", state="composing", media="audio"
        )
    )
    assert recording.content == [BinaryNode(tag="composing", attrs={"media": "audio"})]

    paused = build_chatstate_node(
        BuildChatstateNodeInput(jid="group@g.us", state="paused")
    )
    assert paused.content == [BinaryNode(tag="paused", attrs={})]

    with pytest.raises(ValueError):
        build_chatstate_node(
            BuildChatstateNodeInput(jid="12345@newsletter", state="composing")
        )
    with pytest.raises(ValueError):
        build_chatstate_node(
            BuildChatstateNodeInput(jid="12345@broadcast", state="composing")
        )
    with pytest.raises(ValueError):
        build_chatstate_node(
            BuildChatstateNodeInput(jid="group@g.us", state="paused", media="audio")
        )


def test_presence_subscribe_emits_subscribe_stanza() -> None:
    subscribe = build_presence_subscribe_node(
        BuildPresenceSubscribeNodeInput(jid="5511999999999@s.whatsapp.net")
    )
    assert subscribe == BinaryNode(
        tag="presence",
        attrs={"type": "subscribe", "to": "5511999999999@s.whatsapp.net"},
    )

    extras = build_presence_subscribe_node(
        BuildPresenceSubscribeNodeInput(
            jid="5511999999999@s.whatsapp.net",
            name="Vinicius",
            context="group@g.us",
        )
    )
    assert extras.attrs == {
        "type": "subscribe",
        "to": "5511999999999@s.whatsapp.net",
        "name": "Vinicius",
        "context": "group@g.us",
    }

    with pytest.raises(ValueError):
        build_presence_subscribe_node(
            BuildPresenceSubscribeNodeInput(jid="12345@newsletter")
        )


def test_passive_media_and_device_builders() -> None:
    passive = build_passive_mode_iq_node("passive")
    assert passive.attrs["type"] == "set"
    assert passive.attrs["xmlns"] == "passive"
    assert isinstance(passive.content, list)
    assert passive.content[0].tag == "passive"

    media = build_media_conn_iq()
    assert media.attrs["type"] == "set"
    assert media.attrs["xmlns"] == "w:m"
    assert isinstance(media.content, list)
    assert media.content[0].tag == "media_conn"

    remove = build_remove_companion_device_iq(
        "5511999999999:3@s.whatsapp.net", "user_initiated"
    )
    assert remove.attrs["type"] == "set"
    assert remove.attrs["xmlns"] == "md"
    assert isinstance(remove.content, list)
    child = remove.content[0]
    assert child.tag == "remove-companion-device"
    assert child.attrs["jid"] == "5511999999999:3@s.whatsapp.net"
    assert child.attrs["reason"] == "user_initiated"


def test_email_builders_produce_account_namespace_stanzas() -> None:
    get = build_get_email_iq()
    assert get.attrs["type"] == "get"
    assert get.attrs["to"] == "s.whatsapp.net"
    assert get.attrs["xmlns"] == WA_EMAIL_XMLNS
    assert isinstance(get.content, list)
    assert get.content[0].tag == WA_EMAIL_TAGS["EMAIL"]
    assert get.content[0].content is None

    set_no_ctx = build_set_email_iq("foo@bar.com")
    assert set_no_ctx.attrs["type"] == "set"
    assert isinstance(set_no_ctx.content, list)
    email_node = set_no_ctx.content[0]
    assert email_node.tag == WA_EMAIL_TAGS["EMAIL"]
    assert isinstance(email_node.content, list)
    assert len(email_node.content) == 1
    assert email_node.content[0].tag == WA_EMAIL_TAGS["EMAIL_ADDRESS"]
    assert email_node.content[0].content == "foo@bar.com"

    set_ctx = build_set_email_iq("a@b.co", WA_EMAIL_CONTEXTS["ONBOARDING"])
    assert isinstance(set_ctx.content, list)
    assert isinstance(set_ctx.content[0].content, list)
    children = set_ctx.content[0].content
    assert len(children) == 2
    assert children[0].tag == WA_EMAIL_TAGS["CONTEXT"]
    assert children[0].content == "onboarding"
    assert children[1].tag == WA_EMAIL_TAGS["EMAIL_ADDRESS"]

    with pytest.raises(ValueError, match="email length must be between"):
        build_set_email_iq("")
    with pytest.raises(ValueError, match="email length must be between"):
        build_set_email_iq("x" * 321)

    request = build_request_email_verification_code_iq(
        BuildRequestEmailVerificationCodeInput(language_code="pt", locale_code="BR")
    )
    assert request.attrs["type"] == "set"
    assert isinstance(request.content, list)
    verify_node = request.content[0]
    assert verify_node.tag == WA_EMAIL_TAGS["VERIFY_EMAIL"]
    assert isinstance(verify_node.content, list)
    assert verify_node.content[0].tag == WA_EMAIL_TAGS["LG"]
    assert verify_node.content[0].content == "pt"
    assert verify_node.content[1].tag == WA_EMAIL_TAGS["LC"]
    assert verify_node.content[1].content == "BR"

    with pytest.raises(ValueError, match="languageCode"):
        build_request_email_verification_code_iq(
            BuildRequestEmailVerificationCodeInput(language_code="p", locale_code="BR")
        )
    with pytest.raises(ValueError, match="localeCode"):
        build_request_email_verification_code_iq(
            BuildRequestEmailVerificationCodeInput(
                language_code="pt", locale_code="BRAA"
            )
        )

    verify = build_verify_email_code_iq("123456")
    assert isinstance(verify.content, list)
    code_child = verify.content[0]
    assert code_child.tag == WA_EMAIL_TAGS["VERIFY_EMAIL"]
    assert isinstance(code_child.content, list)
    assert code_child.content[0].tag == WA_EMAIL_TAGS["CODE"]
    assert code_child.content[0].content == "123456"
    with pytest.raises(ValueError, match="6 chars"):
        build_verify_email_code_iq("12345")

    confirm = build_confirm_email_iq()
    assert confirm.attrs["type"] == "set"
    assert isinstance(confirm.content, list)
    assert confirm.content[0].tag == WA_EMAIL_TAGS["CONFIRM_EMAIL"]
    assert confirm.content[0].content is None

    confirm_ctx = build_confirm_email_iq(WA_EMAIL_CONTEXTS["SETTINGS"])
    assert isinstance(confirm_ctx.content, list)
    assert isinstance(confirm_ctx.content[0].content, list)
    assert confirm_ctx.content[0].content[0].tag == WA_EMAIL_TAGS["CONTEXT"]
    assert confirm_ctx.content[0].content[0].content == "settings"


def test_abprops_builder_carries_hash_and_refresh_id() -> None:
    bare = build_get_ab_props_iq()
    assert bare.attrs["type"] == "get"
    assert bare.attrs["xmlns"] == "abt"
    assert isinstance(bare.content, list)
    props = bare.content[0]
    assert props.tag == "props"
    assert props.attrs["protocol"] == "1"

    synced = build_get_ab_props_iq(hash="h1", refresh_id=7)
    assert isinstance(synced.content, list)
    synced_props = synced.content[0]
    assert synced_props.attrs["hash"] == "h1"
    assert synced_props.attrs["refresh_id"] == "7"


def test_tos_builders_and_response_parsing() -> None:
    query = build_tos_query_iq(["n1"])
    assert query.attrs["type"] == "get"
    assert query.attrs["xmlns"] == "tos"

    update = build_tos_update_iq(["n1", "n2"])
    assert update.attrs["type"] == "set"

    with pytest.raises(ValueError, match="at least one notice id"):
        build_tos_query_iq([])
    with pytest.raises(ValueError, match="at least one notice id"):
        build_tos_update_iq([])

    result = parse_tos_query_response(
        BinaryNode(
            tag="iq",
            attrs={"type": "result"},
            content=[
                BinaryNode(
                    tag="tos",
                    attrs={"refresh": "60"},
                    content=[
                        BinaryNode(tag="notice", attrs={"id": "a"}),
                        BinaryNode(tag="notice", attrs={"id": "b", "state": "false"}),
                    ],
                )
            ],
        )
    )
    assert result.refresh_seconds == 60
    assert [(n.id, n.accepted) for n in result.notices] == [
        ("a", True),
        ("b", False),
    ]

    with pytest.raises(ValueError, match="missing <tos> node"):
        parse_tos_query_response(BinaryNode(tag="iq", attrs={"type": "result"}))


def test_business_profile_builders() -> None:
    get = build_get_business_profile_iq(["5511999999999@s.whatsapp.net"])
    assert get.attrs["type"] == "get"
    assert get.attrs["xmlns"] == "w:biz"
    assert isinstance(get.content, list)
    assert get.content[0].tag == "business_profile"
    assert get.content[0].attrs["v"] == "116"

    hours_iq = build_edit_business_profile_iq(
        WaEditBusinessProfileInput(
            business_hours=WaBusinessHours(
                timezone="America/Sao_Paulo",
                config=(
                    WaBusinessHoursConfig(
                        day_of_week="mon",
                        mode="specific_hours",
                        open_time=540,
                        close_time=1080,
                    ),
                    WaBusinessHoursConfig(
                        day_of_week="tue",
                        mode="open_24h",
                        open_time=0,
                        close_time=1440,
                    ),
                    WaBusinessHoursConfig(day_of_week="wed", mode="appointment_only"),
                ),
            )
        )
    )
    assert isinstance(hours_iq.content, list)
    profile = hours_iq.content[0]
    assert profile.tag == "business_profile"
    assert profile.attrs["mutation_type"] == "delta"
    assert isinstance(profile.content, list)
    hours = next(c for c in profile.content if c.tag == "business_hours")
    assert hours.attrs["timezone"] == "America/Sao_Paulo"
    assert isinstance(hours.content, list)
    assert len(hours.content) == 3
    assert hours.content[0].attrs["open_time"] == "540"
    assert hours.content[0].attrs["close_time"] == "1080"
    assert "open_time" not in hours.content[1].attrs
    assert "close_time" not in hours.content[1].attrs
    assert "open_time" not in hours.content[2].attrs

    with pytest.raises(ValueError, match="invalid business hours mode"):
        build_edit_business_profile_iq(
            WaEditBusinessProfileInput(
                business_hours=WaBusinessHours(
                    config=(WaBusinessHoursConfig(day_of_week="sun", mode="open"),)
                )
            )
        )

    with pytest.raises(ValueError, match="at most 2 websites"):
        build_edit_business_profile_iq(
            WaEditBusinessProfileInput(
                websites=(
                    WaBusinessWebsite(url="https://a.example"),
                    WaBusinessWebsite(url="https://b.example"),
                    WaBusinessWebsite(url="https://c.example"),
                )
            )
        )

    verified = build_get_verified_name_iq("5511999999999@s.whatsapp.net")
    assert verified.attrs["type"] == "get"
    assert isinstance(verified.content, list)
    assert verified.content[0].attrs["jid"] == "5511999999999@s.whatsapp.net"

    usync_node = build_get_business_usync_query_node()
    assert usync_node.tag == "business"
    assert isinstance(usync_node.content, list)
    assert usync_node.content[0].tag == "verified_name"

    update = build_cover_photo_iq(
        BuildCoverPhotoUpdateInput(id="1", timestamp="2", token="t")
    )
    assert isinstance(update.content, list)
    cover = update.content[0].content
    assert isinstance(cover, list)
    assert cover[0].attrs == {
        "op": "update",
        "id": "1",
        "ts": "2",
        "token": "t",
    }

    delete = build_cover_photo_iq(BuildCoverPhotoDeleteInput(id="1"))
    assert isinstance(delete.content, list)
    delete_cover = delete.content[0].content
    assert isinstance(delete_cover, list)
    assert delete_cover[0].attrs == {"op": "delete", "id": "1"}
