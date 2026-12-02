"""Port of ``src/message/encode/__tests__/media-payload.test.ts``."""

from __future__ import annotations

from typing import Any

from zapy._message.encode.media_payload import (
    ResolvedMediaPayload,
    resolve_media_payload,
)

_KEY = bytes([1, 2, 3])
_SHA = bytes([4, 5, 6])
_ENC_SHA = bytes([7, 8, 9])


class _FakeLong:
    """Minimal protobuf ``Long`` stand-in exposing ``toNumber``."""

    def toNumber(self) -> int:  # noqa: N802 - mirrors the protobufjs ``Long`` API
        return 9876


def test_resolve_media_payload_returns_none_when_empty_or_without_media() -> None:
    assert resolve_media_payload(None) is None
    assert resolve_media_payload({}) is None
    assert resolve_media_payload({"conversation": "hi"}) is None


def test_resolve_media_payload_returns_none_when_direct_path_or_key_missing() -> None:
    assert resolve_media_payload({"imageMessage": {"mediaKey": _KEY}}) is None
    assert resolve_media_payload({"imageMessage": {"directPath": "/x"}}) is None


def test_resolve_media_payload_maps_image_and_document() -> None:
    assert resolve_media_payload(
        {
            "imageMessage": {
                "directPath": "/img",
                "mediaKey": _KEY,
                "fileSha256": _SHA,
                "fileEncSha256": _ENC_SHA,
                "mimetype": "image/jpeg",
                "fileLength": 1234,
            }
        }
    ) == ResolvedMediaPayload(
        media_type="image",
        direct_path="/img",
        media_key=_KEY,
        file_sha256=_SHA,
        file_enc_sha256=_ENC_SHA,
        mimetype="image/jpeg",
        file_length=1234,
    )

    doc = resolve_media_payload(
        {"documentMessage": {"directPath": "/doc", "mediaKey": _KEY}}
    )
    assert doc is not None
    assert doc.media_type == "document"
    assert doc.direct_path == "/doc"
    assert doc.file_length is None


def test_resolve_media_payload_distinguishes_video_gif_audio_ptt_and_ptv() -> None:
    video = resolve_media_payload(
        {"videoMessage": {"directPath": "/v", "mediaKey": _KEY}}
    )
    assert video is not None and video.media_type == "video"

    gif = resolve_media_payload(
        {"videoMessage": {"directPath": "/v", "mediaKey": _KEY, "gifPlayback": True}}
    )
    assert gif is not None and gif.media_type == "gif"

    audio = resolve_media_payload(
        {"audioMessage": {"directPath": "/a", "mediaKey": _KEY}}
    )
    assert audio is not None and audio.media_type == "audio"

    ptt = resolve_media_payload(
        {"audioMessage": {"directPath": "/a", "mediaKey": _KEY, "ptt": True}}
    )
    assert ptt is not None and ptt.media_type == "ptt"

    ptv = resolve_media_payload(
        {"ptvMessage": {"directPath": "/ptv", "mediaKey": _KEY}}
    )
    assert ptv is not None and ptv.media_type == "ptv"

    sticker = resolve_media_payload(
        {"stickerMessage": {"directPath": "/s", "mediaKey": _KEY}}
    )
    assert sticker is not None and sticker.media_type == "sticker"


def test_resolve_media_payload_maps_group_history_bundle() -> None:
    bundle = resolve_media_payload(
        {
            "messageHistoryBundle": {
                "directPath": "/gh",
                "mediaKey": _KEY,
                "fileSha256": _SHA,
                "fileEncSha256": _ENC_SHA,
                "mimetype": "application/protobuf",
            }
        }
    )
    assert bundle is not None
    assert bundle.media_type == "group-history"
    assert bundle.direct_path == "/gh"
    assert bundle.mimetype == "application/protobuf"
    assert bundle.file_length is None


def test_resolve_media_payload_unwraps_envelope_wrappers() -> None:
    wrapped = resolve_media_payload(
        {
            "ephemeralMessage": {
                "message": {"imageMessage": {"directPath": "/img", "mediaKey": _KEY}}
            }
        }
    )
    assert wrapped is not None and wrapped.media_type == "image"

    wrapped_doc = resolve_media_payload(
        {
            "documentWithCaptionMessage": {
                "message": {"documentMessage": {"directPath": "/d", "mediaKey": _KEY}}
            }
        }
    )
    assert wrapped_doc is not None and wrapped_doc.media_type == "document"

    wrapped_view_once = resolve_media_payload(
        {
            "viewOnceMessageV2": {
                "message": {
                    "videoMessage": {
                        "directPath": "/v",
                        "mediaKey": _KEY,
                        "gifPlayback": True,
                    }
                }
            }
        }
    )
    assert wrapped_view_once is not None and wrapped_view_once.media_type == "gif"


def test_resolve_media_payload_reads_sticker_inside_lottie_and_audio_wrappers() -> None:
    sticker = {
        "stickerMessage": {
            "directPath": "/st",
            "mediaKey": _KEY,
            "mimetype": "image/webp",
        }
    }
    cases: list[dict[str, Any]] = [
        {"lottieStickerMessage": {"message": sticker}},
        {"audioStickerMessage": {"message": sticker}},
        {
            "ephemeralMessage": {
                "message": {"audioStickerMessage": {"message": sticker}}
            }
        },
    ]
    for message in cases:
        payload = resolve_media_payload(message)
        assert payload is not None
        assert payload.media_type == "sticker"
        assert payload.direct_path == "/st"
        assert payload.mimetype == "image/webp"


def test_resolve_media_payload_converts_protobuf_long_file_length() -> None:
    payload = resolve_media_payload(
        {
            "imageMessage": {
                "directPath": "/img",
                "mediaKey": _KEY,
                "fileLength": _FakeLong(),
            }
        }
    )
    assert payload is not None
    assert payload.file_length == 9876
