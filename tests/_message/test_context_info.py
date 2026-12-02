"""Port of ``src/message/__tests__/context-info.test.ts``."""

from __future__ import annotations

from typing import Any

from zapy._message.context_info import (
    WaQuoteRef,
    WaSendContextInfo,
    WaSendContextResolveInput,
    apply_context_info,
    build_context_info_proto,
    get_context_info,
    pick_incoming_ephemeral_setting_timestamp,
    pick_incoming_expiration_seconds,
    resolve_send_context_info,
)
from zapy._message.encode.content import MessageDict


def test_build_context_info_proto_maps_friendly_fields() -> None:
    ctx = build_context_info_proto(
        WaSendContextInfo(
            quoted_message_id="msg-1",
            quoted_participant="sender@s.whatsapp.net",
            quoted_remote_jid="group@g.us",
            quoted_message={"conversation": "orig"},
            is_forwarded=True,
            forwarding_score=2,
            mentioned_jids=("a@s.whatsapp.net", "b@s.whatsapp.net"),
            is_spoiler=True,
            expiration_seconds=3600,
            group_subject="Grupo X",
            parent_group_jid="parent@g.us",
        )
    )
    assert ctx["stanzaId"] == "msg-1"
    assert ctx["participant"] == "sender@s.whatsapp.net"
    assert ctx["remoteJid"] == "group@g.us"
    assert ctx["quotedMessage"] == {"conversation": "orig"}
    assert ctx["isForwarded"] is True
    assert ctx["forwardingScore"] == 2
    assert ctx["mentionedJid"] == ["a@s.whatsapp.net", "b@s.whatsapp.net"]
    assert ctx["isSpoiler"] is True
    assert ctx["expiration"] == 3600
    assert ctx["groupSubject"] == "Grupo X"
    assert ctx["parentGroupJid"] == "parent@g.us"


def test_build_context_info_proto_raw_overrides_friendly_fields() -> None:
    ctx = build_context_info_proto(
        WaSendContextInfo(
            is_forwarded=True, raw={"isForwarded": False, "afterReadDuration": 60}
        )
    )
    assert ctx["isForwarded"] is False
    assert ctx["afterReadDuration"] == 60


def test_apply_context_info_injects_into_matching_submessage() -> None:
    out = apply_context_info(
        {"imageMessage": {"url": "u", "mimetype": "image/jpeg"}},
        WaSendContextInfo(quoted_message_id="q-1"),
    )
    assert out["imageMessage"]["contextInfo"]["stanzaId"] == "q-1"


def test_apply_context_info_merges_into_existing_context_info() -> None:
    out = apply_context_info(
        {
            "extendedTextMessage": {
                "text": "hi",
                "contextInfo": {"mentionedJid": ["x@s.whatsapp.net"]},
            }
        },
        WaSendContextInfo(quoted_message_id="q-1"),
    )
    assert out["extendedTextMessage"]["contextInfo"]["stanzaId"] == "q-1"
    assert out["extendedTextMessage"]["contextInfo"]["mentionedJid"] == [
        "x@s.whatsapp.net"
    ]


def test_apply_context_info_promotes_conversation() -> None:
    out = apply_context_info(
        {"conversation": "hello"}, WaSendContextInfo(is_spoiler=True)
    )
    assert "conversation" not in out
    assert out["extendedTextMessage"]["text"] == "hello"
    assert out["extendedTextMessage"]["contextInfo"]["isSpoiler"] is True


def test_apply_context_info_creates_extended_text_when_empty() -> None:
    out = apply_context_info({}, WaSendContextInfo(is_forwarded=True))
    assert out["extendedTextMessage"]["contextInfo"]["isForwarded"] is True


def test_apply_context_info_noop_on_null_or_empty() -> None:
    original: dict[str, Any] = {"conversation": "x"}
    assert apply_context_info(original, None) is original
    assert apply_context_info(original, WaSendContextInfo()) == original


def test_apply_context_info_does_not_mutate_submessage() -> None:
    image = {"url": "u", "mimetype": "image/jpeg"}
    out = apply_context_info(
        {"imageMessage": image}, WaSendContextInfo(quoted_message_id="q-1")
    )
    assert out is not None
    assert out["imageMessage"] is not image
    assert image == {"url": "u", "mimetype": "image/jpeg"}
    assert out["imageMessage"] == {
        "url": "u",
        "mimetype": "image/jpeg",
        "contextInfo": {"stanzaId": "q-1"},
    }


def test_apply_context_info_writes_quote_into_wrapped_sticker() -> None:
    sticker = {"mimetype": "image/webp", "isLottie": True}
    out = apply_context_info(
        {"audioStickerMessage": {"message": {"stickerMessage": sticker}}},
        WaSendContextInfo(
            quoted_message_id="q-1",
            quoted_participant="peer@lid",
            expiration_seconds=86_400,
        ),
    )
    assert out == {
        "audioStickerMessage": {
            "message": {
                "stickerMessage": {
                    "mimetype": "image/webp",
                    "isLottie": True,
                    "contextInfo": {
                        "stanzaId": "q-1",
                        "participant": "peer@lid",
                        "expiration": 86_400,
                    },
                }
            }
        }
    }
    assert sticker == {"mimetype": "image/webp", "isLottie": True}
    assert "contextInfo" not in sticker


def test_apply_context_info_writes_into_lottie_wrapper() -> None:
    out = apply_context_info(
        {"lottieStickerMessage": {"message": {"stickerMessage": {"isLottie": True}}}},
        WaSendContextInfo(quoted_message_id="q-2", expiration_seconds=604_800),
    )
    assert out == {
        "lottieStickerMessage": {
            "message": {
                "stickerMessage": {
                    "isLottie": True,
                    "contextInfo": {"stanzaId": "q-2", "expiration": 604_800},
                }
            }
        }
    }


def test_apply_context_info_goes_through_every_envelope() -> None:
    cases: list[tuple[str, MessageDict]] = [
        (
            "ephemeralMessage",
            {"ephemeralMessage": {"message": {"imageMessage": {"url": "u"}}}},
        ),
        (
            "viewOnceMessage",
            {"viewOnceMessage": {"message": {"imageMessage": {"url": "u"}}}},
        ),
        (
            "viewOnceMessageV2",
            {"viewOnceMessageV2": {"message": {"imageMessage": {"url": "u"}}}},
        ),
        (
            "documentWithCaptionMessage",
            {"documentWithCaptionMessage": {"message": {"imageMessage": {"url": "u"}}}},
        ),
        (
            "groupMentionedMessage",
            {"groupMentionedMessage": {"message": {"imageMessage": {"url": "u"}}}},
        ),
        (
            "deviceSentMessage",
            {
                "deviceSentMessage": {
                    "destinationJid": "peer@lid",
                    "message": {"imageMessage": {"url": "u"}},
                }
            },
        ),
        (
            "botInvokeMessage",
            {"botInvokeMessage": {"message": {"imageMessage": {"url": "u"}}}},
        ),
        (
            "groupStatusMessage",
            {"groupStatusMessage": {"message": {"imageMessage": {"url": "u"}}}},
        ),
        (
            "groupStatusMessageV2",
            {"groupStatusMessageV2": {"message": {"imageMessage": {"url": "u"}}}},
        ),
        (
            "botForwardedMessage",
            {"botForwardedMessage": {"message": {"imageMessage": {"url": "u"}}}},
        ),
    ]
    for label, message in cases:
        out = apply_context_info(
            message, WaSendContextInfo(quoted_message_id="q-3", expiration_seconds=900)
        )
        envelope_key = next(iter(message))
        assert "contextInfo" not in out[envelope_key], label
        if "destinationJid" in message[envelope_key]:
            assert (
                out[envelope_key]["destinationJid"]
                == message[envelope_key]["destinationJid"]
            )
        assert out[envelope_key]["message"] == {
            "imageMessage": {
                "url": "u",
                "contextInfo": {"stanzaId": "q-3", "expiration": 900},
            }
        }, label
        assert message[envelope_key]["message"] == {"imageMessage": {"url": "u"}}, label
        assert pick_incoming_expiration_seconds(out) == 900, label
        assert get_context_info(out) == {"stanzaId": "q-3", "expiration": 900}, label


def test_apply_context_info_reaches_nested_envelopes() -> None:
    message: dict[str, Any] = {
        "messageContextInfo": {"deviceListMetadataVersion": 2},
        "ephemeralMessage": {
            "message": {
                "audioStickerMessage": {
                    "message": {"stickerMessage": {"isLottie": True}}
                }
            }
        },
    }
    out = apply_context_info(message, WaSendContextInfo(quoted_message_id="q-4"))
    assert out == {
        "messageContextInfo": {"deviceListMetadataVersion": 2},
        "ephemeralMessage": {
            "message": {
                "audioStickerMessage": {
                    "message": {
                        "stickerMessage": {
                            "isLottie": True,
                            "contextInfo": {"stanzaId": "q-4"},
                        }
                    }
                }
            }
        },
    }
    assert message["ephemeralMessage"]["message"]["audioStickerMessage"]["message"] == {
        "stickerMessage": {"isLottie": True}
    }


def test_apply_context_info_merges_wrapped_sticker_context() -> None:
    out = apply_context_info(
        {
            "lottieStickerMessage": {
                "message": {
                    "stickerMessage": {
                        "contextInfo": {"mentionedJid": ["x@s.whatsapp.net"]}
                    }
                }
            }
        },
        WaSendContextInfo(quoted_message_id="q-5"),
    )
    assert out["lottieStickerMessage"]["message"]["stickerMessage"]["contextInfo"] == {
        "mentionedJid": ["x@s.whatsapp.net"],
        "stanzaId": "q-5",
    }


def test_apply_context_info_promotes_wrapped_conversation() -> None:
    message: dict[str, Any] = {
        "ephemeralMessage": {"message": {"conversation": "hello"}}
    }
    out = apply_context_info(message, WaSendContextInfo(is_spoiler=True))
    assert out == {
        "ephemeralMessage": {
            "message": {
                "extendedTextMessage": {
                    "text": "hello",
                    "contextInfo": {"isSpoiler": True},
                }
            }
        }
    }
    assert message == {"ephemeralMessage": {"message": {"conversation": "hello"}}}


def test_apply_context_info_returns_same_wrapped_when_nothing_to_apply() -> None:
    message: dict[str, Any] = {
        "audioStickerMessage": {"message": {"stickerMessage": {}}}
    }
    assert apply_context_info(message, None) is message
    assert apply_context_info(message, WaSendContextInfo()) == message


def test_readers_see_wrapped_sticker_context_info() -> None:
    sticker_ctx = {
        "stanzaId": "q-6",
        "expiration": 3_600,
        "ephemeralSettingTimestamp": 1_751_808_692,
    }
    sticker = {"stickerMessage": {"contextInfo": dict(sticker_ctx)}}
    messages: list[MessageDict] = [
        {"lottieStickerMessage": {"message": dict(sticker)}},
        {"audioStickerMessage": {"message": dict(sticker)}},
        {
            "ephemeralMessage": {
                "message": {"lottieStickerMessage": {"message": dict(sticker)}}
            }
        },
        {
            "ephemeralMessage": {
                "message": {"audioStickerMessage": {"message": dict(sticker)}}
            }
        },
    ]
    for message in messages:
        label = next(iter(message))
        assert pick_incoming_expiration_seconds(message) == 3_600, label
        assert pick_incoming_ephemeral_setting_timestamp(message) == 1_751_808_692, (
            label
        )
        assert get_context_info(message) == sticker_ctx, label


def test_readers_look_inside_view_once_and_device_sent() -> None:
    inner = {"imageMessage": {"contextInfo": {"expiration": 900, "stanzaId": "q-7"}}}
    wrapped: list[MessageDict] = [
        {"viewOnceMessage": {"message": dict(inner)}},
        {"deviceSentMessage": {"destinationJid": "peer@lid", "message": dict(inner)}},
    ]
    for message in wrapped:
        assert pick_incoming_expiration_seconds(message) == 900
        assert get_context_info(message) == {"expiration": 900, "stanzaId": "q-7"}


def test_readers_return_nothing_for_wrapped_sticker_without_context() -> None:
    message: dict[str, Any] = {
        "audioStickerMessage": {"message": {"stickerMessage": {"isLottie": True}}}
    }
    assert pick_incoming_expiration_seconds(message) is None
    assert pick_incoming_ephemeral_setting_timestamp(message) is None
    assert get_context_info(message) is None
    assert get_context_info({}) is None


def test_resolve_returns_none_when_empty() -> None:
    assert resolve_send_context_info(WaSendContextResolveInput()) is None


def test_resolve_quote_from_event_shape() -> None:
    result = resolve_send_context_info(
        WaSendContextResolveInput(
            quote={
                "key": {
                    "id": "m-1",
                    "remoteJid": "group@g.us",
                    "participant": "a@s.whatsapp.net",
                }
            }
        )
    )
    assert result == WaSendContextInfo(
        quoted_message_id="m-1",
        quoted_participant="a@s.whatsapp.net",
        quoted_remote_jid="group@g.us",
    )


def test_resolve_quote_from_quote_ref_shape() -> None:
    result = resolve_send_context_info(
        WaSendContextResolveInput(
            quote=WaQuoteRef(
                id="m-2",
                participant="a@s.whatsapp.net",
                remote_jid="group@g.us",
                message={"conversation": "orig"},
            )
        )
    )
    assert result is not None
    assert result.quoted_message_id == "m-2"
    assert result.quoted_participant == "a@s.whatsapp.net"
    assert result.quoted_message == {"conversation": "orig"}


def test_resolve_dm_quote_participant_from_peer() -> None:
    result = resolve_send_context_info(
        WaSendContextResolveInput(
            quote={"key": {"id": "m-3", "remoteJid": "peer@lid", "fromMe": False}}
        )
    )
    assert result is not None
    assert result.quoted_participant == "peer@lid"
    assert result.quoted_remote_jid == "peer@lid"


def test_resolve_dm_quote_participant_from_me_lid() -> None:
    result = resolve_send_context_info(
        WaSendContextResolveInput(
            quote={"key": {"id": "m-4", "remoteJid": "peer@lid", "fromMe": True}},
            me_lid="me@lid",
        )
    )
    assert result is not None
    assert result.quoted_participant == "me@lid"
    assert result.quoted_remote_jid == "peer@lid"


def test_resolve_group_quote_has_no_dm_fallback() -> None:
    result = resolve_send_context_info(
        WaSendContextResolveInput(
            quote={"key": {"id": "m-5", "remoteJid": "g@g.us", "fromMe": False}}
        )
    )
    assert result is not None
    assert result.quoted_participant is None


def test_resolve_prefers_explicit_quote_participant() -> None:
    result = resolve_send_context_info(
        WaSendContextResolveInput(
            quote={
                "key": {
                    "id": "m-6",
                    "remoteJid": "peer@lid",
                    "participant": "explicit@lid",
                    "fromMe": False,
                }
            }
        )
    )
    assert result is not None
    assert result.quoted_participant == "explicit@lid"


def test_resolve_flat_key_quote_from_me() -> None:
    result = resolve_send_context_info(
        WaSendContextResolveInput(
            quote={"id": "m-7", "remoteJid": "peer@lid", "fromMe": True},
            me_lid="me@lid",
        )
    )
    assert result is not None
    assert result.quoted_participant == "me@lid"
    assert result.quoted_remote_jid == "peer@lid"


def test_resolve_flat_key_quote_not_from_me() -> None:
    result = resolve_send_context_info(
        WaSendContextResolveInput(
            quote={"id": "m-8", "remoteJid": "peer@lid", "fromMe": False},
            me_lid="me@lid",
        )
    )
    assert result is not None
    assert result.quoted_participant == "peer@lid"


def test_resolve_omits_remote_jid_for_same_chat_quote() -> None:
    result = resolve_send_context_info(
        WaSendContextResolveInput(
            quote={"id": "m-9", "remoteJid": "peer@lid", "fromMe": False},
            target_jid="peer@lid",
        )
    )
    assert result is not None
    assert result.quoted_remote_jid is None
    assert result.quoted_participant == "peer@lid"
    assert result.quoted_message_id == "m-9"


def test_resolve_emits_remote_jid_for_cross_chat_quote() -> None:
    result = resolve_send_context_info(
        WaSendContextResolveInput(
            quote={"id": "m-10", "remoteJid": "other@lid", "fromMe": False},
            target_jid="peer@lid",
        )
    )
    assert result is not None
    assert result.quoted_remote_jid == "other@lid"


def test_resolve_device_suffixed_target_is_same_chat() -> None:
    result = resolve_send_context_info(
        WaSendContextResolveInput(
            quote={"id": "m-11", "remoteJid": "peer@lid", "fromMe": False},
            target_jid="peer:3@lid",
        )
    )
    assert result is not None
    assert result.quoted_remote_jid is None


def test_resolve_emits_remote_jid_without_target() -> None:
    result = resolve_send_context_info(
        WaSendContextResolveInput(
            quote={"id": "m-12", "remoteJid": "peer@lid", "fromMe": False}
        )
    )
    assert result is not None
    assert result.quoted_remote_jid == "peer@lid"


def test_resolve_clears_inherited_remote_jid_for_same_chat() -> None:
    result = resolve_send_context_info(
        WaSendContextResolveInput(
            options_level=WaSendContextInfo(quoted_remote_jid="stale@lid"),
            quote={"id": "m-13", "remoteJid": "peer@lid", "fromMe": False},
            target_jid="peer@lid",
        )
    )
    assert result is not None
    assert result.quoted_remote_jid is None


def test_resolve_forward_default_score() -> None:
    result = resolve_send_context_info(WaSendContextResolveInput(forward=True))
    assert result is not None
    assert result.is_forwarded is True
    assert result.forwarding_score == 1


def test_resolve_forward_increments_existing_score() -> None:
    result = resolve_send_context_info(
        WaSendContextResolveInput(
            content_level=WaSendContextInfo(forwarding_score=3), forward=True
        )
    )
    assert result is not None
    assert result.forwarding_score == 4


def test_resolve_forward_explicit_score() -> None:
    result = resolve_send_context_info(WaSendContextResolveInput(forward={"score": 4}))
    assert result is not None
    assert result.forwarding_score == 4


def test_resolve_mentions() -> None:
    result = resolve_send_context_info(
        WaSendContextResolveInput(mentions=("a@s.whatsapp.net",))
    )
    assert result is not None
    assert result.mentioned_jids == ("a@s.whatsapp.net",)


def test_build_maps_ephemeral_setting_timestamp() -> None:
    ctx = build_context_info_proto(
        WaSendContextInfo(
            expiration_seconds=86_400, ephemeral_setting_timestamp=1_751_808_692
        )
    )
    assert ctx["expiration"] == 86_400
    assert ctx["ephemeralSettingTimestamp"] == 1_751_808_692


def test_build_omits_ephemeral_setting_timestamp_when_absent() -> None:
    ctx = build_context_info_proto(WaSendContextInfo(expiration_seconds=86_400))
    assert ctx["expiration"] == 86_400
    assert "ephemeralSettingTimestamp" not in ctx


def test_build_maps_disappearing_mode_trigger() -> None:
    ctx = build_context_info_proto(
        WaSendContextInfo(
            expiration_seconds=86_400,
            ephemeral_setting_timestamp=1_751_808_692,
            disappearing_mode_trigger=1,
        )
    )
    assert ctx["disappearingMode"] == {"trigger": 1}


def test_build_omits_disappearing_mode_when_absent() -> None:
    ctx = build_context_info_proto(WaSendContextInfo(expiration_seconds=86_400))
    assert ctx["expiration"] == 86_400
    assert "disappearingMode" not in ctx


def test_resolve_merges_all_levels() -> None:
    result = resolve_send_context_info(
        WaSendContextResolveInput(
            content_level=WaSendContextInfo(is_spoiler=True),
            options_level=WaSendContextInfo(group_subject="G"),
            quote={
                "key": {
                    "id": "q-1",
                    "remoteJid": "g@g.us",
                    "participant": "a@s.whatsapp.net",
                }
            },
            forward=True,
            mentions=("a@s.whatsapp.net",),
        )
    )
    assert result is not None
    assert result.is_spoiler is True
    assert result.group_subject == "G"
    assert result.quoted_message_id == "q-1"
    assert result.is_forwarded is True
    assert result.mentioned_jids == ("a@s.whatsapp.net",)
