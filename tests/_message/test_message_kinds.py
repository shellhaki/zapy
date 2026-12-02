"""Port of ``src/message/kinds/__tests__/bot.test.ts`` and ``group-history.test.ts``."""

from __future__ import annotations

import zlib
from typing import Any

import pytest

from zapy._crypto.core.primitives import aes_gcm_encrypt
from zapy._message.crypto.addon_crypto import build_addon_additional_data
from zapy._message.encode.content import MessageDict
from zapy._message.kinds.bot import (
    attach_bot_metadata,
    attach_bot_thread,
    build_bot_invoke_proto_copy,
    decrypt_bot_chunk,
    derive_bot_chunk_key,
    extract_invoked_bot_jid,
    gen_bot_msg_secret,
)
from zapy._message.kinds.group_history import (
    GROUP_HISTORY_FIELDS,
    WaGroupHistoryBundleEncoding,
    decode_group_history_bundle,
    encode_group_history_bundle,
    stream_group_history_bundle,
)
from zapy._message.kinds.sticker_pack import (
    StickerPackZipEntry,
    to_sticker_pack_proto_stickers,
    to_sticker_pack_zip_entries,
    validate_sticker_pack_input,
)
from zapy._message.types import (
    WaSendStickerPackMessage,
    WaSendStickerPackStickerInput,
    WaSendStickerPackTrayIcon,
)
from zapy._proto import WAProto_pb2

GROUP_JID = "120363000000000000@g.us"


def _parent_secret(fill: int) -> bytes:
    return bytes([fill]) * 32


def test_bot_secret_derivation_is_deterministic() -> None:
    parent = _parent_secret(11)
    assert len(gen_bot_msg_secret(parent)) == 32
    assert gen_bot_msg_secret(parent) == gen_bot_msg_secret(parent)
    assert gen_bot_msg_secret(parent) != gen_bot_msg_secret(_parent_secret(12))
    with pytest.raises(ValueError, match="must be 32 bytes"):
        gen_bot_msg_secret(bytes([0]) * 31)


def _chunk_key(
    bot_msg_secret: bytes,
    salt_id: str = "CHUNK-1",
    target_sender_jid: str = "867051314767696@bot",
    author_jid: str = "551100000000@s.whatsapp.net",
) -> bytes:
    return derive_bot_chunk_key(
        bot_msg_secret=bot_msg_secret,
        salt_id=salt_id,
        target_sender_jid=target_sender_jid,
        author_jid=author_jid,
    )


def test_bot_chunk_key_depends_on_salt_target_and_author() -> None:
    bot_msg_secret = _parent_secret(33)
    first = _chunk_key(bot_msg_secret)
    assert len(first) == 32
    assert first == _chunk_key(bot_msg_secret)
    assert first != _chunk_key(bot_msg_secret, salt_id="CHUNK-2")
    assert first != _chunk_key(bot_msg_secret, target_sender_jid="1273596044787272@bot")
    assert first != _chunk_key(bot_msg_secret, author_jid="551199999999@s.whatsapp.net")
    with pytest.raises(ValueError, match="salt id"):
        _chunk_key(bot_msg_secret, salt_id="")


def test_decrypt_bot_chunk_reverses_hkdf_aes_gcm_round_trip() -> None:
    parent = _parent_secret(7)
    salt_id = "CHUNK-1"
    target_sender_jid = "867051314767696@bot"
    author_jid = "551100000000@s.whatsapp.net"
    key = derive_bot_chunk_key(
        bot_msg_secret=gen_bot_msg_secret(parent),
        salt_id=salt_id,
        target_sender_jid=target_sender_jid,
        author_jid=author_jid,
    )
    iv = bytes([2]) * 12
    plaintext = bytes([1, 2, 3, 4, 5])
    ciphertext = aes_gcm_encrypt(
        key, iv, plaintext, build_addon_additional_data(salt_id, author_jid)
    )
    assert (
        decrypt_bot_chunk(
            parent_message_secret=parent,
            salt_id=salt_id,
            target_sender_jid=target_sender_jid,
            author_jid=author_jid,
            enc_iv=iv,
            enc_payload=ciphertext,
        )
        == plaintext
    )


def test_attach_bot_metadata_sets_bot_metadata_fields() -> None:
    base: MessageDict = {"conversation": "hi"}
    assert attach_bot_metadata(base) is base
    enriched = attach_bot_metadata(
        base, persona_id="p-meta", invoker_jid="5511000000000@lid"
    )
    assert enriched["conversation"] == "hi"
    assert enriched["messageContextInfo"]["botMetadata"]["personaId"] == "p-meta"
    assert (
        enriched["messageContextInfo"]["botMetadata"]["invokerJid"]
        == "5511000000000@lid"
    )
    assert base == {"conversation": "hi"}


def test_attach_bot_thread_adds_thread_and_client_info() -> None:
    out = attach_bot_metadata({"conversation": "hi"}, capabilities=[1, 2])
    assert out["messageContextInfo"]["botMetadata"]["capabilityMetadata"] == {
        "capabilities": [1, 2]
    }
    threaded = attach_bot_thread(out, ai_thread_id="t-1", remote_jid="peer@lid")
    thread_id = threaded["messageContextInfo"]["threadId"][0]
    assert thread_id["threadType"] == WAProto_pb2.ThreadID.ThreadType.Value("AI_THREAD")
    assert thread_id["threadKey"] == {
        "remoteJid": "peer@lid",
        "fromMe": True,
        "id": "t-1",
    }
    client_info = threaded["messageContextInfo"]["botMetadata"]["botThreadInfo"][
        "clientInfo"
    ]
    assert client_info[
        "type"
    ] == WAProto_pb2.AIThreadInfo.AIThreadClientInfo.AIThreadType.Value("DEFAULT")


def test_extract_invoked_bot_jid_across_bodies() -> None:
    bot = "867051314767696@bot"
    assert (
        extract_invoked_bot_jid(
            {
                "botInvokeMessage": {
                    "message": {
                        "extendedTextMessage": {
                            "text": "@x oi",
                            "contextInfo": {"mentionedJid": [bot]},
                        }
                    }
                }
            }
        )
        == bot
    )
    assert extract_invoked_bot_jid({"conversation": "oi"}) is None


def test_build_bot_invoke_proto_copy_drops_message_secret() -> None:
    message: MessageDict = {
        "conversation": "hi",
        "messageContextInfo": {
            "messageSecret": b"s" * 32,
            "deviceListMetadataVersion": 2,
        },
    }
    copied = build_bot_invoke_proto_copy(message)
    assert copied["messageContextInfo"] == {
        "messageSecret": None,
        "deviceListMetadataVersion": 2,
    }
    assert message["messageContextInfo"]["messageSecret"] == b"s" * 32
    with_secret = build_bot_invoke_proto_copy(message, bot_message_secret=b"b" * 32)
    assert with_secret["messageContextInfo"]["botMessageSecret"] == b"b" * 32
    plain: MessageDict = {"conversation": "hi"}
    assert build_bot_invoke_proto_copy(plain) is plain


def _web_message(mid: str, text: str, timestamp: int) -> MessageDict:
    return {
        "key": {
            "id": mid,
            "remoteJid": GROUP_JID,
            "fromMe": False,
            "participant": "5511999999999@s.whatsapp.net",
        },
        "message": {"conversation": text},
        "messageTimestamp": timestamp,
    }


def test_group_history_bundle_round_trips_through_zlib() -> None:
    messages = [_web_message("A", "first", 100), _web_message("B", "second", 200)]
    bundle = encode_group_history_bundle(messages)
    assert isinstance(bundle, WaGroupHistoryBundleEncoding)
    assert bundle.compressed[0] == 0x78
    assert bundle.compressed != bundle.encoded
    decoded = decode_group_history_bundle(bundle.compressed)
    assert len(decoded["messages"]) == 2
    assert decoded["messages"][0]["key"]["id"] == "A"
    assert decoded["messages"][0]["message"] == {"conversation": "first"}
    assert decoded["messages"][1]["key"]["id"] == "B"
    assert decoded.get("outOfWindowPinnedMessages", []) == []


def test_group_history_bundle_carries_out_of_window_pins() -> None:
    bundle = encode_group_history_bundle(
        [_web_message("A", "recent", 300)], [_web_message("P", "old pin", 1)]
    )
    decoded = decode_group_history_bundle(bundle.compressed)
    assert len(decoded["messages"]) == 1
    assert len(decoded["outOfWindowPinnedMessages"]) == 1
    assert decoded["outOfWindowPinnedMessages"][0]["key"]["id"] == "P"


def test_encode_group_history_omits_empty_pins() -> None:
    without_pins = encode_group_history_bundle([_web_message("A", "x", 1)])
    with_empty_pins = encode_group_history_bundle([_web_message("A", "x", 1)], [])
    assert with_empty_pins.encoded == without_pins.encoded


def test_decode_group_history_rejects_non_zlib() -> None:
    with pytest.raises(ValueError, match="zlib"):
        decode_group_history_bundle(bytes([1, 2, 3, 4]))


def _collect_streamed(
    inflated: bytes, max_record_bytes: int | None = None
) -> list[tuple[Any, bool]]:
    seen: list[tuple[Any, bool]] = []
    stream_group_history_bundle(
        inflated,
        lambda message, out_of_window: seen.append(
            (message["key"]["id"], out_of_window)
        ),
        max_record_bytes,
    )
    return seen


def _proto_record(mid: str, text: str, timestamp: int) -> WAProto_pb2.WebMessageInfo:
    return WAProto_pb2.WebMessageInfo(
        key=WAProto_pb2.MessageKey(
            id=mid,
            remoteJid=GROUP_JID,
            fromMe=False,
            participant="5511999999999@s.whatsapp.net",
        ),
        message=WAProto_pb2.Message(conversation=text),
        messageTimestamp=timestamp,
    )


def test_stream_group_history_matches_buffered_decode() -> None:
    inflated = WAProto_pb2.GroupHistory(
        messages=[_proto_record("A", "first", 100), _proto_record("B", "second", 200)],
        commentMessages=[_proto_record("C", "comment", 150)],
        uncountedAssociatedMessageLists=[
            WAProto_pb2.UnCountedAssociatedMessageList(
                parentMessage=WAProto_pb2.MessageKey(id="A", remoteJid=GROUP_JID),
                messages=[_proto_record("U", "associated", 160)],
            )
        ],
        outOfWindowPinnedMessages=[_proto_record("P", "old pin", 1)],
    ).SerializeToString()
    reference = WAProto_pb2.GroupHistory.FromString(inflated)
    streamed = _collect_streamed(inflated, None)
    assert streamed == [("A", False), ("B", False), ("P", True)]
    assert [entry[0] for entry in streamed if not entry[1]] == [
        message.key.id for message in reference.messages
    ]
    assert [entry[0] for entry in streamed if entry[1]] == [
        message.key.id for message in reference.outOfWindowPinnedMessages
    ]


def test_stream_group_history_walks_real_compressed_bundle() -> None:
    bundle = encode_group_history_bundle(
        [_web_message("A", "recent", 300)], [_web_message("P", "old pin", 1)]
    )
    streamed = _collect_streamed(zlib.decompress(bundle.compressed), None)
    assert streamed == [("A", False), ("P", True)]


def test_stream_group_history_rejects_record_over_max() -> None:
    inflated = WAProto_pb2.GroupHistory(
        messages=[
            _proto_record("A", "a fairly long message body to push past the cap", 100)
        ]
    ).SerializeToString()
    with pytest.raises(ValueError, match="exceeds the 8 byte limit"):
        _collect_streamed(inflated, 8)


def test_group_history_field_numbers_match_generated_encoder() -> None:
    def field_number(value: bytes) -> int:
        assert len(value) > 0
        tag = value[0]
        return tag // 8

    probe_messages = WAProto_pb2.GroupHistory(
        messages=[WAProto_pb2.WebMessageInfo()]
    ).SerializeToString()
    probe_pins = WAProto_pb2.GroupHistory(
        outOfWindowPinnedMessages=[WAProto_pb2.WebMessageInfo()]
    ).SerializeToString()
    assert {
        "MESSAGES": field_number(probe_messages),
        "OUT_OF_WINDOW_PINNED_MESSAGES": field_number(probe_pins),
    } == dict(GROUP_HISTORY_FIELDS)


def test_stream_group_history_rejects_truncated_stream() -> None:
    inflated = WAProto_pb2.GroupHistory(
        messages=[_proto_record("A", "first", 100)]
    ).SerializeToString()
    with pytest.raises(ValueError, match="unexpected end of protobuf stream"):
        _collect_streamed(inflated[:-3], None)


def test_stream_group_history_records_survive_the_walk() -> None:
    secret = bytes([1, 2, 3, 4, 5, 6, 7, 8])
    messages = [
        {
            "key": {"id": f"S{index}", "remoteJid": GROUP_JID, "fromMe": False},
            "message": {"conversation": f"body {index} {'x' * 80}"},
            "messageTimestamp": 100 + index,
            "messageSecret": secret,
        }
        for index in range(2_000)
    ]
    bundle = encode_group_history_bundle(messages)
    assert len(bundle.encoded) > 64 * 1024
    chunks = [
        bundle.encoded[offset : offset + 64]
        for offset in range(0, len(bundle.encoded), 64)
    ]
    retained: list[MessageDict] = []
    stream_group_history_bundle(
        chunks, lambda message, _out: retained.append(message), None
    )
    assert len(retained) == 2_000
    for message in retained:
        assert message["messageSecret"] == secret


def _sticker_pack(
    stickers: list[WaSendStickerPackStickerInput] | None = None,
    tray_icon: WaSendStickerPackTrayIcon | None = None,
) -> WaSendStickerPackMessage:
    return WaSendStickerPackMessage(
        sticker_pack_id="pack-1",
        name="Pack",
        publisher="zapy",
        stickers=tuple(
            stickers
            if stickers is not None
            else [
                WaSendStickerPackStickerInput(
                    media=b"webp-1", file_name="1.webp", emojis=("😀",)
                )
            ]
        ),
        tray_icon=tray_icon
        if tray_icon is not None
        else WaSendStickerPackTrayIcon(media=b"tray", file_name="tray.png"),
    )


def test_validate_sticker_pack_input() -> None:
    validate_sticker_pack_input(_sticker_pack())
    with pytest.raises(ValueError, match="at least one sticker"):
        validate_sticker_pack_input(_sticker_pack(stickers=[]))
    with pytest.raises(ValueError, match="trayIcon requires"):
        validate_sticker_pack_input(
            _sticker_pack(
                tray_icon=WaSendStickerPackTrayIcon(media=b"tray", file_name="")
            )
        )
    with pytest.raises(ValueError, match="collides"):
        validate_sticker_pack_input(
            _sticker_pack(
                tray_icon=WaSendStickerPackTrayIcon(media=b"tray", file_name="1.webp")
            )
        )


def test_sticker_pack_zip_entries_order() -> None:
    entries = to_sticker_pack_zip_entries(_sticker_pack())
    assert entries == [
        StickerPackZipEntry(file_name="1.webp", source=b"webp-1"),
        StickerPackZipEntry(file_name="tray.png", source=b"tray"),
    ]


def test_sticker_pack_proto_stickers_mapping() -> None:
    stickers = to_sticker_pack_proto_stickers(
        _sticker_pack(
            stickers=[
                WaSendStickerPackStickerInput(
                    media=b"webp-1",
                    file_name="1.webp",
                    emojis=("😀",),
                    is_animated=True,
                ),
                WaSendStickerPackStickerInput(
                    media=b"lottie",
                    file_name="2.json",
                    emojis=(),
                    is_lottie=True,
                    mimetype="application/json",
                ),
            ]
        )
    )
    assert stickers[0] == {
        "fileName": "1.webp",
        "emojis": ["😀"],
        "isAnimated": True,
        "isLottie": False,
        "mimetype": "image/webp",
    }
    assert stickers[1]["mimetype"] == "application/json"
    assert stickers[1]["isLottie"] is True
