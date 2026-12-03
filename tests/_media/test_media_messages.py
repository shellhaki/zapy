"""Port of the builder/transfer sections of ``src/media/__tests__/media.test.ts``.

The media-conn parser case also lives in ``test_conn.py`` (deduped here);
the local-HTTP transfer cases live in ``test_transfer.py`` (integration).
Processor hooks use the landed ``zapy._client.media`` snake_case contract.
"""

from __future__ import annotations

import io
import json
import os
import tempfile
from types import SimpleNamespace
from typing import Any

import pytest

from zapy._client.media import (
    WaMediaOptions,
    parse_webp_animation,
    run_media_processor,
)
from zapy._infra.log import create_noop_logger
from zapy._media import (
    MEDIA_UPLOAD_PATHS,
    NEWSLETTER_MEDIA_UPLOAD_PATHS,
    PPS_UPLOAD_PATHS,
)
from zapy._media.crypto.crypto import WaMediaCrypto
from zapy._message.messaging.messages import (
    WaMediaMessageOptions,
    build_media_message_content,
    get_media_conn,
)
from zapy._transport.types import BinaryNode

_LOGGER = create_noop_logger()


class _Clock:
    def __init__(self, now_ms: int) -> None:
        self._now_ms = now_ms

    def now_ms(self) -> int:
        return self._now_ms

    def now_seconds(self) -> int:
        return self._now_ms // 1_000


def _media_conn_node(auth: str = "token", ttl: str = "120") -> BinaryNode:
    return BinaryNode(
        tag="iq",
        attrs={"type": "result"},
        content=[
            BinaryNode(
                tag="media_conn",
                attrs={"auth": auth, "ttl": ttl},
                content=[
                    BinaryNode(tag="host", attrs={"hostname": "mmg.whatsapp.net"})
                ],
            )
        ],
    )


def _options(
    transfer: Any = None,
    query: Any = None,
    clock_ms: int = 1_700_000_000_000,
    media: Any = None,
) -> WaMediaMessageOptions:
    cache: dict[str, Any] = {}
    return WaMediaMessageOptions(
        logger=_LOGGER,
        media_transfer=transfer,
        query_with_context=query,
        get_media_conn_cache=lambda: cache.get("conn"),
        set_media_conn_cache=lambda value: cache.__setitem__("conn", value),
        server_clock=_Clock(clock_ms),
        media=media,
    )


class _StubResponse:
    def __init__(self, status: int) -> None:
        self.status = status


class _StubTransfer:
    """Transfer double: records uploads, replays canned JSON (kwargs convention)."""

    def __init__(self, payload: bytes, status: int = 200) -> None:
        self._payload = payload
        self._status = status
        self.upload_requests: list[dict[str, Any]] = []

    async def upload_stream(self, **kwargs: Any) -> _StubResponse:
        self.upload_requests.append(dict(kwargs))
        return _StubResponse(self._status)

    async def read_response_bytes(self, response: Any) -> bytes:
        return bytes(self._payload)


def _json_transfer(data: Any, status: int = 200) -> _StubTransfer:
    return _StubTransfer(json.dumps(data).encode("utf-8"), status)


def _create_webp(chunks: list[tuple[str, int]]) -> tuple[bytes, list[int]]:
    vp8x_length = 10
    total = 12 + 8 + vp8x_length
    for _, payload_length in chunks:
        total += 8 + payload_length + (payload_length % 2)
    out = bytearray(total)
    out[0:4] = b"RIFF"
    out[8:12] = b"WEBP"
    out[12:16] = b"VP8X"
    out[16] = vp8x_length
    offsets: list[int] = []
    offset = 12 + 8 + vp8x_length
    for tag, payload_length in chunks:
        offsets.append(offset)
        out[offset : offset + 4] = tag.encode("ascii")
        out[offset + 4 : offset + 8] = payload_length.to_bytes(4, "little")
        offset += 8 + payload_length + (payload_length % 2)
    return bytes(out), offsets


async def test_get_media_conn_caches_until_grace_window() -> None:
    calls = 0

    async def _query(*args: Any) -> BinaryNode:
        nonlocal calls
        calls += 1
        return _media_conn_node("auth-token", "120")

    options = _options(transfer=object(), query=_query)
    first = await get_media_conn(options, False)
    assert first.auth == "auth-token"
    second = await get_media_conn(options, False)
    assert second.auth == "auth-token"
    assert calls == 1


async def test_builds_text_passthrough() -> None:
    async def _query(*args: Any) -> BinaryNode:
        raise AssertionError("not used")

    built = await build_media_message_content(_options(query=_query), "hello")
    assert built.message == {"conversation": "hello"}


async def test_uploads_ptv_bytes_and_maps_response_fields() -> None:
    transfer = _json_transfer(
        {"url": "https://mmg.whatsapp.net/mms/video/ok", "direct_path": "/mms/video/ok"}
    )

    async def _query(*args: Any) -> BinaryNode:
        return _media_conn_node("auth-token", "120")

    built = await build_media_message_content(
        _options(transfer=transfer, query=_query),
        {
            "type": "ptv",
            "media": bytes([1, 2, 3, 4]),
            "mimetype": "video/mp4",
            "seconds": 7,
        },
    )
    assert built.message["ptvMessage"] is not None
    assert built.message["ptvMessage"]["fileLength"] == 4
    assert built.message["ptvMessage"]["seconds"] == 7
    assert len(built.message["ptvMessage"]["streamingSidecar"]) > 0
    assert len(transfer.upload_requests) == 1
    url = transfer.upload_requests[0]["url"]
    assert "/mms/video/" in url
    assert "auth=auth-token" in url
    assert "token=" in url
    assert (transfer.upload_requests[0]["content_length"] or 0) > 0


async def test_continues_probe_when_thumbnail_generation_fails() -> None:
    logged: list[Any] = []

    class _Logger:
        def debug(self, message: str, context: Any = None) -> None:
            pass

        def trace(self, message: str, context: Any = None) -> None:
            pass

        def warn(self, message: str, context: Any = None) -> None:
            pass

        def error(self, message: str, context: Any = None) -> None:
            logged.append((message, context))

        def child(self, bindings: Any = None, level: Any = None) -> Any:
            return self

    async def _thumb(*args: Any) -> Any:
        raise ValueError("thumbnail failed")

    async def _probe(*args: Any) -> dict[str, Any]:
        return {"duration_seconds": 9, "width": 640, "height": 480}

    media = WaMediaOptions(
        processor=SimpleNamespace(generate_video_thumbnail=_thumb, probe_media=_probe)
    )
    transfer = _json_transfer(
        {
            "url": "https://mmg.whatsapp.net/mms/video/thumb-fail",
            "direct_path": "/mms/video/thumb-fail",
        }
    )

    async def _query(*args: Any) -> BinaryNode:
        return _media_conn_node("auth-token", "120")

    options = _options(transfer=transfer, query=_query, media=media)
    options = WaMediaMessageOptions(
        logger=_Logger(),  # type: ignore[arg-type]
        media_transfer=transfer,
        query_with_context=_query,
        get_media_conn_cache=options.get_media_conn_cache,
        set_media_conn_cache=options.set_media_conn_cache,
        server_clock=options.server_clock,
        media=media,
    )
    built = await build_media_message_content(
        options,
        {"type": "video", "media": bytes([1, 2, 3, 4]), "mimetype": "video/mp4"},
    )
    assert built.message["videoMessage"]["seconds"] == 9
    assert built.message["videoMessage"]["width"] == 640
    assert built.message["videoMessage"]["height"] == 480
    assert built.message["videoMessage"]["jpegThumbnail"] is None
    assert len(logged) == 1


async def test_fills_only_missing_probe_fields() -> None:
    async def _probe(*args: Any) -> dict[str, Any]:
        return {"duration_seconds": 15, "width": 320, "height": 240}

    media = WaMediaOptions(processor=SimpleNamespace(probe_media=_probe))
    transfer = _json_transfer(
        {
            "url": "https://mmg.whatsapp.net/mms/video/partial-probe",
            "direct_path": "/mms/video/partial-probe",
        }
    )

    async def _query(*args: Any) -> BinaryNode:
        return _media_conn_node("auth-token", "120")

    built = await build_media_message_content(
        _options(transfer=transfer, query=_query, media=media),
        {
            "type": "video",
            "media": bytes([1, 2, 3, 4]),
            "mimetype": "video/mp4",
            "width": 999,
        },
    )
    assert built.message["videoMessage"]["seconds"] == 15
    assert built.message["videoMessage"]["width"] == 999
    assert built.message["videoMessage"]["height"] == 240


_ASSOCIATION: dict[str, Any] = {
    "messageAssociation": {
        "associationType": 1,
        "parentMessageKey": {
            "remoteJid": "123@lid",
            "fromMe": True,
            "id": "PARENT",
        },
    }
}


def _context_options() -> WaMediaMessageOptions:
    async def _query(*args: Any) -> BinaryNode:
        return _media_conn_node("auth-token", "120")

    async def _upload(**kwargs: Any) -> _StubResponse:
        body = kwargs.get("body")
        if body is not None and hasattr(body, "read"):
            body.read()
        return _StubResponse(200)

    async def _read_bytes(response: Any) -> bytes:
        return json.dumps(
            {
                "url": "https://mmg.whatsapp.net/mms/image/ok",
                "direct_path": "/mms/image/ok",
            }
        ).encode("utf-8")

    transfer = SimpleNamespace(
        upload_stream=_upload,
        read_response_bytes=_read_bytes,
    )
    return _options(transfer=transfer, query=_query)


async def test_sends_message_context_info_next_to_image() -> None:
    built = await build_media_message_content(
        _context_options(),
        {
            "type": "image",
            "media": bytes([1, 2, 3]),
            "mimetype": "image/jpeg",
            "caption": "hi",
            "messageContextInfo": _ASSOCIATION,
        },
    )
    assert built.message["imageMessage"]["caption"] == "hi"
    assert "messageContextInfo" not in built.message["imageMessage"]
    assert (
        built.message["messageContextInfo"]["messageAssociation"]
        == (_ASSOCIATION["messageAssociation"])
    )


async def test_sends_message_context_info_next_to_video() -> None:
    built = await build_media_message_content(
        _context_options(),
        {
            "type": "video",
            "media": bytes([1, 2, 3]),
            "mimetype": "video/mp4",
            "messageContextInfo": _ASSOCIATION,
        },
    )
    assert built.message["videoMessage"] is not None
    assert "messageContextInfo" not in built.message["videoMessage"]
    assert (
        built.message["messageContextInfo"]["messageAssociation"]
        == (_ASSOCIATION["messageAssociation"])
    )


async def test_adds_no_top_level_keys_without_message_context_info() -> None:
    built = await build_media_message_content(
        _context_options(),
        {"type": "image", "media": bytes([1, 2, 3]), "mimetype": "image/jpeg"},
    )
    assert list(built.message.keys()) == ["imageMessage"]


async def test_accepts_message_context_info_on_sticker_pack() -> None:
    built = await build_media_message_content(
        _context_options(),
        {
            "type": "sticker-pack",
            "stickerPackId": "pack",
            "name": "Pack",
            "publisher": "Me",
            "stickers": [
                {"media": bytes([1, 2, 3]), "fileName": "a.webp", "emojis": ["x"]}
            ],
            "trayIcon": {"media": bytes([4, 5, 6]), "fileName": "tray.png"},
            "coverThumbnail": bytes([7, 8, 9]),
            "messageContextInfo": _ASSOCIATION,
        },
    )
    assert built.message["stickerPackMessage"]["stickerPackId"] == "pack"
    assert "messageContextInfo" not in built.message["stickerPackMessage"]
    assert (
        built.message["messageContextInfo"]["messageAssociation"]
        == (_ASSOCIATION["messageAssociation"])
    )


async def test_reuses_streamed_media_across_processor_steps() -> None:
    calls: list[dict[str, Any]] = []

    async def _probe(input: Any, ctx: Any) -> dict[str, Any]:
        calls.append({"step": "probe", "is_stream": not isinstance(input, bytes)})
        return {"duration_seconds": 11}

    async def _waveform(input: Any, ctx: Any) -> dict[str, Any]:
        calls.append({"step": "waveform", "is_stream": not isinstance(input, bytes)})
        return {"waveform": bytes([4, 5, 6]), "duration_seconds": 7}

    media = WaMediaOptions(
        processor=SimpleNamespace(probe_media=_probe, compute_waveform=_waveform)
    )
    transfer = _json_transfer(
        {
            "url": "https://mmg.whatsapp.net/mms/audio/streamed",
            "direct_path": "/mms/audio/streamed",
        }
    )

    async def _query(*args: Any) -> BinaryNode:
        return _media_conn_node("auth-token", "120")

    built = await build_media_message_content(
        _options(transfer=transfer, query=_query, media=media),
        {
            "type": "audio",
            "media": io.BytesIO(bytes([1, 2, 3, 4])),
            "mimetype": "audio/ogg",
        },
    )
    assert built.message["audioMessage"]["seconds"] == 11
    assert built.message["audioMessage"]["waveform"] == bytes([4, 5, 6])
    assert len(built.message["audioMessage"]["streamingSidecar"]) > 0
    assert calls == [
        {"step": "probe", "is_stream": True},
        {"step": "waveform", "is_stream": True},
    ]


async def test_supports_file_path_input_for_upload_and_processing() -> None:
    processor_inputs: list[Any] = []

    async def _thumb(input: Any, max_edge: int, ctx: Any) -> dict[str, Any]:
        processor_inputs.append(input)
        return {"jpeg_thumbnail": bytes([0xFF, 0xD8]), "width": 48, "height": 48}

    async def _probe(input: Any, ctx: Any) -> dict[str, Any]:
        processor_inputs.append(input)
        return {"duration_seconds": 12, "width": 640, "height": 480}

    media = WaMediaOptions(
        processor=SimpleNamespace(generate_video_thumbnail=_thumb, probe_media=_probe)
    )
    transfer = _json_transfer(
        {
            "url": "https://mmg.whatsapp.net/mms/video/from-path",
            "direct_path": "/mms/video/from-path",
        }
    )

    async def _query(*args: Any) -> BinaryNode:
        return _media_conn_node("auth-token", "120")

    fd, path = tempfile.mkstemp(prefix="zapy-media-path-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(bytes([1, 2, 3, 4]))
        built = await build_media_message_content(
            _options(transfer=transfer, query=_query, media=media),
            {"type": "video", "media": path, "mimetype": "video/mp4"},
        )
        assert built.message["videoMessage"]["seconds"] == 12
        assert built.message["videoMessage"]["width"] == 640
        assert built.message["videoMessage"]["height"] == 480
        assert built.message["videoMessage"]["jpegThumbnail"] == bytes([0xFF, 0xD8])
        assert processor_inputs == [path, path]
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


async def test_propagates_upload_response_errors_for_byte_uploads() -> None:
    async def _query(*args: Any) -> BinaryNode:
        return _media_conn_node()

    content = {"type": "image", "media": bytes([1, 2, 3]), "mimetype": "image/jpeg"}

    with pytest.raises(ValueError, match=r"media upload failed with status 500"):
        await build_media_message_content(
            _options(transfer=_StubTransfer(b"{}", 500), query=_query), content
        )

    with pytest.raises(ValueError, match="media upload returned invalid json"):
        await build_media_message_content(
            _options(transfer=_StubTransfer(b"not-json"), query=_query), content
        )

    with pytest.raises(
        ValueError, match=r"media upload response missing url/direct_path"
    ):
        await build_media_message_content(
            _options(transfer=_json_transfer({"url": "https://mmg/a"}), query=_query),
            content,
        )


async def test_cleans_encrypted_temp_file_when_stream_upload_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cleanup_paths: list[str] = []
    original = WaMediaCrypto.cleanup_encrypted_file

    async def _recording(file_path: str) -> None:
        cleanup_paths.append(file_path)
        await original(file_path)

    monkeypatch.setattr(
        WaMediaCrypto, "cleanup_encrypted_file", staticmethod(_recording)
    )

    async def _query(*args: Any) -> BinaryNode:
        return _media_conn_node()

    async def _failing_upload(**kwargs: Any) -> Any:
        raise ValueError("forced stream upload failure")

    async def _read_empty(response: Any) -> bytes:
        return b""

    transfer = SimpleNamespace(
        upload_stream=_failing_upload, read_response_bytes=_read_empty
    )
    with pytest.raises(ValueError, match="forced stream upload failure"):
        await build_media_message_content(
            _options(transfer=transfer, query=_query),
            {
                "type": "audio",
                "media": io.BytesIO(bytes([1, 2, 3, 4])),
                "mimetype": "audio/ogg",
            },
        )
    assert len(cleanup_paths) == 1
    assert not os.path.exists(cleanup_paths[0])


def test_parse_webp_animation_skips_chunks_and_respects_padding() -> None:
    webp, offsets = _create_webp([("ICCP", 3), ("ANMF", 4)])
    assert parse_webp_animation(webp) is not None
    found = parse_webp_animation(webp)
    assert found is not None
    assert found.is_animated is True
    assert found.first_frame_length == offsets[1] + 8 + 4


def test_parse_webp_animation_returns_none_for_malformed_sizes() -> None:
    webp, offsets = _create_webp([("JUNK", 0)])
    raw = bytearray(webp)
    size_offset = offsets[0] + 4
    raw[size_offset : size_offset + 4] = (0x80000000).to_bytes(4, "little")
    assert parse_webp_animation(bytes(raw)) is None


async def test_run_media_processor_fills_image_dimensions() -> None:
    async def _thumb(input: Any, max_edge: int, ctx: Any) -> dict[str, Any]:
        return {"jpeg_thumbnail": bytes([0xFF, 0xD8]), "width": 123, "height": 45}

    media = WaMediaOptions(processor=SimpleNamespace(generate_image_thumbnail=_thumb))
    result = await run_media_processor(
        media,
        bytes([1, 2, 3]),
        {"type": "image", "media": bytes([1, 2, 3]), "mimetype": "image/jpeg"},
        _LOGGER,
    )
    assert result.width == 123
    assert result.height == 45
    assert result.jpeg_thumbnail == bytes([0xFF, 0xD8])


async def test_run_media_processor_derives_audio_seconds() -> None:
    async def _waveform(input: Any, ctx: Any) -> dict[str, Any]:
        return {"waveform": bytes([4, 5, 6]), "duration_seconds": 7.9}

    media = WaMediaOptions(processor=SimpleNamespace(compute_waveform=_waveform))
    result = await run_media_processor(
        media,
        bytes([1, 2, 3]),
        {"type": "audio", "media": bytes([1, 2, 3]), "mimetype": "audio/ogg"},
        _LOGGER,
    )
    assert result.seconds == 7
    assert result.waveform == bytes([4, 5, 6])


async def test_run_media_processor_handles_sticker_webp() -> None:
    async def _sticker_thumb(input: Any, max_edge: int, ctx: Any) -> dict[str, Any]:
        return {
            "png_thumbnail": bytes([0x89, 0x50, 0x4E, 0x47]),
            "width": 96,
            "height": 96,
        }

    webp, offsets = _create_webp([("ANMF", 6)])
    media = WaMediaOptions(
        processor=SimpleNamespace(generate_sticker_thumbnail=_sticker_thumb)
    )
    result = await run_media_processor(
        media, webp, {"type": "sticker", "media": webp}, _LOGGER
    )
    assert result.is_animated is True
    assert result.first_frame_length == offsets[0] + 8 + 6
    assert result.width == 96
    assert result.height == 96
    assert result.png_thumbnail == bytes([0x89, 0x50, 0x4E, 0x47])


async def test_run_media_processor_skips_work_without_input() -> None:
    called = False

    async def _waveform(input: Any, ctx: Any) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"waveform": bytes([1]), "duration_seconds": 1}

    media = WaMediaOptions(processor=SimpleNamespace(compute_waveform=_waveform))
    result = await run_media_processor(
        media,
        None,
        {"type": "audio", "media": bytes([1, 2, 3]), "mimetype": "audio/ogg"},
        _LOGGER,
    )
    assert result.seconds is None
    assert called is False


def test_media_upload_paths_cover_all_mms_prefixes() -> None:
    expected = {
        "image": "/mms/image",
        "video": "/mms/video",
        "audio": "/mms/audio",
        "document": "/mms/document",
        "sticker": "/mms/sticker",
        "gif": "/mms/gif",
        "ptt": "/mms/ptt",
        "ptv": "/mms/video",
        "ads-image": "/mms/ads-image",
        "ads-video": "/mms/ads-video",
        "group-history": "/mms/group-history",
        "md-app-state": "/mms/md-app-state",
        "md-msg-hist": "/mms/md-msg-hist",
        "music-artwork": "/mms/music-artwork",
        "newsletter-music-artwork": "/mms/newsletter-music-artwork",
        "sticker-pack": "/mms/sticker-pack",
        "thumbnail-document": "/mms/thumbnail-document",
        "thumbnail-image": "/mms/thumbnail-image",
        "thumbnail-link": "/mms/thumbnail-link",
        "thumbnail-sticker-pack": "/mms/thumbnail-sticker-pack",
        "thumbnail-video": "/mms/thumbnail-video",
        "waffle-image": "/mms/waffle-image",
        "waffle-video": "/mms/waffle-video",
    }
    assert MEDIA_UPLOAD_PATHS == expected
    for key, path in MEDIA_UPLOAD_PATHS.items():
        assert path.startswith("/mms/"), f"{key} should start with /mms/, got {path}"


def test_pps_upload_paths_expose_photo_and_biz_cover() -> None:
    assert PPS_UPLOAD_PATHS == {
        "photo": "/pps/photo",
        "biz-cover-photo": "/pps/biz-cover-photo",
    }


def test_newsletter_upload_paths_use_newsletter_prefix() -> None:
    for kind in (
        "image",
        "video",
        "audio",
        "document",
        "sticker",
        "sticker-pack",
        "gif",
        "ptt",
        "ptv",
        "thumbnail-link",
    ):
        path = NEWSLETTER_MEDIA_UPLOAD_PATHS[kind]
        assert path.startswith("/newsletter/newsletter-"), (
            f"{kind} should start with /newsletter/newsletter-, got {path}"
        )
