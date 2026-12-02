"""Port of ``src/message/encode/__tests__/content.test.ts``."""

from __future__ import annotations

import pytest

from zapy._message.encode.content import (
    MessageDict,
    get_content_type,
    is_send_media_message,
    resolve_button_addon_kind,
    resolve_decrypt_fail_attr,
    resolve_edit_attr,
    resolve_enc_media_type,
    resolve_message_type_attr,
    resolve_meta_attrs,
    resolve_outbound_message_attrs,
    unwrap_message,
)
from zapy._message.encode.device_sent import (
    unwrap_device_sent_message,
    wrap_device_sent_message,
)
from zapy._message.encode.padding import unpad_pkcs7, write_random_pad_max16

# ``proto.Message.ProtocolMessage.Type`` numeric values used by the oracle tests.
_REVOKE = 0
_MESSAGE_EDIT = 14


def test_content_helpers_detect_media_payload_and_resolve_message_type() -> None:
    assert (
        is_send_media_message({"type": "image", "media": bytes([1]), "mimetype": "x"})
        is True
    )
    assert is_send_media_message({}) is False

    assert resolve_message_type_attr({"reactionMessage": {}}) == "reaction"
    assert resolve_message_type_attr({"imageMessage": {}}) == "media"
    assert resolve_message_type_attr({"conversation": "text"}) == "text"
    assert resolve_message_type_attr({"pollCreationMessage": {}}) == "poll"


def test_group_status_wrappers_resolve_stanza_attrs_of_inner_message() -> None:
    assert (
        resolve_message_type_attr(
            {"groupStatusMessageV2": {"message": {"imageMessage": {}}}}
        )
        == "media"
    )
    assert (
        resolve_enc_media_type(
            {"groupStatusMessageV2": {"message": {"imageMessage": {}}}}
        )
        == "image"
    )

    assert (
        resolve_message_type_attr(
            {"groupStatusMessageV2": {"message": {"conversation": "hi"}}}
        )
        == "text"
    )
    assert (
        resolve_enc_media_type(
            {"groupStatusMessageV2": {"message": {"conversation": "hi"}}}
        )
        is None
    )

    assert (
        resolve_message_type_attr(
            {"groupStatusMessage": {"message": {"videoMessage": {}}}}
        )
        == "media"
    )
    assert (
        resolve_enc_media_type(
            {"groupStatusMessage": {"message": {"videoMessage": {}}}}
        )
        == "video"
    )


def test_ai_rich_response_family_resolves_to_text() -> None:
    assert resolve_message_type_attr({"richResponseMessage": {}}) == "text"
    assert (
        resolve_message_type_attr(
            {"botForwardedMessage": {"message": {"richResponseMessage": {}}}}
        )
        == "text"
    )
    assert (
        resolve_enc_media_type(
            {"botForwardedMessage": {"message": {"richResponseMessage": {}}}}
        )
        is None
    )

    assert (
        resolve_message_type_attr(
            {"botForwardedMessage": {"message": {"imageMessage": {}}}}
        )
        == "media"
    )
    assert (
        resolve_enc_media_type(
            {"botForwardedMessage": {"message": {"imageMessage": {}}}}
        )
        == "image"
    )


def test_lottie_and_audio_sticker_wrappers_resolve_to_sticker_media() -> None:
    sticker: MessageDict = {
        "stickerMessage": {"isLottie": True, "mimetype": "image/webp"}
    }
    lottie: MessageDict = {"lottieStickerMessage": {"message": sticker}}
    audio: MessageDict = {"audioStickerMessage": {"message": sticker}}

    assert unwrap_message(lottie) == sticker
    assert unwrap_message(audio) == sticker
    assert resolve_enc_media_type(lottie) == "sticker"
    assert resolve_enc_media_type(audio) == "sticker"
    assert resolve_message_type_attr(lottie) == "media"
    assert resolve_message_type_attr(audio) == "media"
    assert resolve_outbound_message_attrs(audio)["mediatype"] == "sticker"
    assert resolve_outbound_message_attrs(lottie)["typeAttr"] == "media"


def test_lottie_and_audio_sticker_wrappers_keep_mediatype_inside_other_envelopes() -> (
    None
):
    sticker: MessageDict = {"stickerMessage": {}}
    assert (
        resolve_enc_media_type(
            {
                "ephemeralMessage": {
                    "message": {"lottieStickerMessage": {"message": sticker}}
                }
            }
        )
        == "sticker"
    )
    assert (
        resolve_enc_media_type(
            {
                "ephemeralMessage": {
                    "message": {"audioStickerMessage": {"message": sticker}}
                }
            }
        )
        == "sticker"
    )
    assert (
        resolve_enc_media_type(
            {
                "deviceSentMessage": {
                    "message": {"audioStickerMessage": {"message": sticker}}
                }
            }
        )
        == "sticker"
    )
    assert (
        resolve_enc_media_type(
            {
                "audioStickerMessage": {
                    "message": {"ephemeralMessage": {"message": sticker}}
                }
            }
        )
        == "sticker"
    )


def test_empty_lottie_or_audio_sticker_wrapper_still_carries_sticker_mediatype() -> (
    None
):
    empty: MessageDict = {"audioStickerMessage": {}}
    assert unwrap_message(empty) == empty
    assert resolve_enc_media_type(empty) == "sticker"
    assert resolve_enc_media_type({"lottieStickerMessage": {}}) == "sticker"
    assert (
        resolve_enc_media_type({"audioStickerMessage": {"message": None}}) == "sticker"
    )


def test_get_content_type_picks_payload_key_including_unsuffixed_ones() -> None:
    assert get_content_type(None) is None
    assert get_content_type({}) is None
    assert get_content_type({"conversation": "hi"}) == "conversation"
    assert get_content_type({"imageMessage": {}}) == "imageMessage"
    assert (
        get_content_type({"senderKeyDistributionMessage": {}, "imageMessage": {}})
        == "imageMessage"
    )
    assert get_content_type({"messageHistoryBundle": {}}) == "messageHistoryBundle"
    assert get_content_type({"messageHistoryNotice": {}}) == "messageHistoryNotice"


def test_get_content_type_skips_keys_present_but_holding_no_payload() -> None:
    assert (
        get_content_type({"messageHistoryBundle": None, "imageMessage": {}})
        == "imageMessage"
    )
    assert (
        get_content_type({"imageMessage": None, "conversation": "hi"}) == "conversation"
    )
    assert get_content_type({"imageMessage": None}) is None


def test_resolve_button_addon_kind_classifies_list_and_interactive() -> None:
    assert resolve_button_addon_kind({"listMessage": {}}) == "list"
    assert resolve_button_addon_kind({"buttonsMessage": {}}) == "interactive"
    assert (
        resolve_button_addon_kind({"interactiveMessage": {"nativeFlowMessage": {}}})
        == "interactive"
    )
    assert (
        resolve_button_addon_kind(
            {
                "interactiveMessage": {
                    "nativeFlowMessage": {"buttons": [{"name": "payment_info"}]}
                }
            }
        )
        == "payment_info"
    )
    assert (
        resolve_button_addon_kind(
            {
                "interactiveMessage": {
                    "nativeFlowMessage": {"buttons": [{"name": "review_and_pay"}]}
                }
            }
        )
        == "order_details"
    )
    assert (
        resolve_button_addon_kind(
            {
                "interactiveMessage": {
                    "nativeFlowMessage": {"buttons": [{"name": "form_message"}]}
                }
            }
        )
        == "form_message"
    )
    assert (
        resolve_button_addon_kind(
            {
                "interactiveMessage": {
                    "nativeFlowMessage": {
                        "buttons": [{"name": "cta_url"}, {"name": "form_message"}]
                    }
                }
            }
        )
        == "interactive"
    )
    assert resolve_button_addon_kind({"interactiveMessage": {}}) is None
    assert resolve_button_addon_kind({"conversation": "hi"}) is None
    assert (
        resolve_button_addon_kind(
            {"documentWithCaptionMessage": {"message": {"listMessage": {}}}}
        )
        == "list"
    )
    assert (
        resolve_button_addon_kind(
            {
                "documentWithCaptionMessage": {
                    "message": {"interactiveMessage": {"nativeFlowMessage": {}}}
                }
            }
        )
        == "interactive"
    )


def test_resolve_edit_attr_maps_protobuf_to_correct_edit_values() -> None:
    assert resolve_edit_attr({"conversation": "hello"}) is None
    assert resolve_edit_attr({"protocolMessage": {"type": _REVOKE}}) == "7"
    assert resolve_edit_attr({"protocolMessage": {"type": _MESSAGE_EDIT}}) == "1"
    assert resolve_edit_attr({"reactionMessage": {"text": ""}}) == "7"


def test_resolve_enc_media_type_maps_protobuf_to_media_type_string() -> None:
    assert resolve_enc_media_type({"imageMessage": {}}) == "image"
    assert resolve_enc_media_type({"videoMessage": {"gifPlayback": True}}) == "gif"
    assert resolve_enc_media_type({"audioMessage": {"ptt": True}}) == "ptt"
    assert resolve_enc_media_type({"documentMessage": {}}) == "document"


def test_resolve_enc_media_type_tags_album_as_collection_through_wrappers() -> None:
    assert (
        resolve_enc_media_type({"albumMessage": {"expectedImageCount": 2}})
        == "collection"
    )
    assert (
        resolve_enc_media_type({"ephemeralMessage": {"message": {"albumMessage": {}}}})
        == "collection"
    )
    assert resolve_message_type_attr({"albumMessage": {}}) == "media"


def test_resolve_enc_media_type_leaves_non_album_messages_untouched() -> None:
    assert resolve_enc_media_type({"conversation": "hi"}) is None
    assert resolve_enc_media_type({"imageMessage": {}}) == "image"
    assert (
        resolve_enc_media_type(
            {"extendedTextMessage": {"text": "link", "matchedText": "https://x.com"}}
        )
        == "url"
    )
    assert resolve_enc_media_type({"messageHistoryBundle": {}}) == "group_history"


def test_resolve_meta_attrs_returns_attrs_for_polls_events_and_view_once() -> None:
    assert resolve_meta_attrs({"pollCreationMessage": {}}) == {"polltype": "creation"}
    assert resolve_meta_attrs({"eventMessage": {}}) == {"event_type": "creation"}
    assert resolve_meta_attrs({"viewOnceMessage": {"message": {}}}) == {
        "view_once": "true"
    }


def test_device_sent_wrapping_preserves_context_and_unwrap_restores_payload() -> None:
    wrapped = wrap_device_sent_message(
        {"conversation": "hello", "messageContextInfo": {}},
        "5511@s.whatsapp.net",
    )
    assert wrapped.get("deviceSentMessage") is not None
    unwrapped = unwrap_device_sent_message(wrapped)
    assert unwrapped is not None
    assert unwrapped.get("conversation") == "hello"

    assert unwrap_device_sent_message({"conversation": "x"}) is None


def test_padding_helpers_add_random_padding_and_reverse_pkcs7() -> None:
    padded = write_random_pad_max16(bytes([1, 2, 3]))
    assert len(padded) > 3
    assert 1 <= len(padded) - 3 <= 16

    assert unpad_pkcs7(bytes([10, 11, 2, 2])) == bytes([10, 11])
    with pytest.raises(ValueError, match="empty bytes"):
        unpad_pkcs7(b"")


def test_resolve_outbound_message_attrs_matches_individual_resolvers() -> None:
    corpus: list[MessageDict] = [
        {"conversation": "texto simples"},
        {"extendedTextMessage": {"text": "link", "matchedText": "https://x.com"}},
        {"imageMessage": {"url": "x", "mimetype": "image/jpeg"}},
        {"audioMessage": {"ptt": True}},
        {"videoMessage": {"gifPlayback": True}},
        {"reactionMessage": {"text": ""}},
        {"reactionMessage": {"text": "👍"}},
        {"protocolMessage": {"type": _REVOKE, "key": {"fromMe": True}}},
        {"protocolMessage": {"type": _MESSAGE_EDIT}},
        {"pollCreationMessageV3": {"name": "enquete"}},
        {"pollUpdateMessage": {"vote": {"encPayload": bytes(4)}}},
        {"eventMessage": {"name": "evento"}},
        {"listMessage": {"title": "lista"}},
        {"buttonsMessage": {"contentText": "botoes"}},
        {"interactiveMessage": {"nativeFlowMessage": {}}},
        {"pinInChatMessage": {"key": {"id": "1"}}},
        {"ephemeralMessage": {"message": {"conversation": "efemera"}}},
        {"viewOnceMessage": {"message": {"imageMessage": {"url": "x"}}}},
        {
            "ephemeralMessage": {
                "message": {"viewOnceMessageV2": {"message": {"videoMessage": {}}}}
            }
        },
        {"deviceSentMessage": {"message": {"extendedTextMessage": {"text": "ds"}}}},
        {"groupStatusMessageV2": {"message": {"imageMessage": {"url": "x"}}}},
        {"albumMessage": {"expectedImageCount": 2}},
        {"lottieStickerMessage": {"message": {"stickerMessage": {"isLottie": True}}}},
        {"audioStickerMessage": {"message": {"stickerMessage": {"audioMessage": {}}}}},
        {
            "ephemeralMessage": {
                "message": {"audioStickerMessage": {"message": {"stickerMessage": {}}}}
            }
        },
    ]
    for message in corpus:
        combined = resolve_outbound_message_attrs(message)
        label = str(message)[:60]
        assert combined["buttonAddonKind"] == resolve_button_addon_kind(message), label
        assert combined["typeAttr"] == resolve_message_type_attr(message), label
        assert combined["edit"] == resolve_edit_attr(message), label
        assert combined["mediatype"] == resolve_enc_media_type(message), label
        assert combined["metaAttrs"] == resolve_meta_attrs(message), label
        assert combined["decryptFail"] == resolve_decrypt_fail_attr(message), label
