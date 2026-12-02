"""Tests for ``zapy._client.media`` pure helpers and upload/download seams."""

from __future__ import annotations

import io
import json
from types import SimpleNamespace
from typing import Any

import pytest

from zapy._client.media import (
    ProcessedMediaFields,
    WaDownloadMediaOptions,
    WaMediaOptions,
    assert_media_upload_status,
    assert_readable_file,
    build_media_upload_url,
    cleanup_temp_file,
    download_media_message,
    get_scoped_media_logger,
    has_media_processing_tasks,
    is_readable_stream,
    parse_media_upload_json_body,
    parse_webp_animation,
    perform_plaintext_media_upload,
    read_file_head,
    resolve_media_inputs,
    run_media_processor,
    select_media_upload_host,
    should_generate_sticker_thumbnail,
    should_generate_thumbnail,
    should_generate_waveform,
    should_normalize_voice_note,
    should_probe_media,
    stream_to_temp_file,
)
from zapy._infra.log import create_noop_logger


def test_parse_webp_animation_detects_animated_frame() -> None:
    import struct

    vp8x_payload = bytes(10)
    anmf_payload = bytes(16 + 8)
    chunks = b"VP8X" + struct.pack("<I", 10) + vp8x_payload
    chunks += b"ANMF" + struct.pack("<I", len(anmf_payload)) + anmf_payload
    data = b"RIFF" + struct.pack("<I", 4 + len(chunks)) + b"WEBP" + chunks

    anim = parse_webp_animation(data)
    assert anim is not None
    assert anim.is_animated is True
    assert anim.first_frame_length == len(data)


def test_parse_webp_animation_rejects_short_or_static() -> None:
    assert parse_webp_animation(b"RIFF") is None
    assert parse_webp_animation(bytes(30)) is None


def test_select_media_upload_host_prefers_non_fallback() -> None:
    conn = SimpleNamespace(
        hosts=[
            SimpleNamespace(hostname="fallback", is_fallback=True),
            SimpleNamespace(hostname="primary", is_fallback=False),
        ]
    )
    assert select_media_upload_host(conn) == "primary"
    with pytest.raises(ValueError, match="no upload hosts"):
        select_media_upload_host(SimpleNamespace(hosts=[]))


def test_build_media_upload_url_encodes_auth_and_media_id() -> None:
    url = build_media_upload_url("h.example", "/p", "a+b", b"\x00\x01")
    assert url.startswith("https://h.example/p/")
    assert "auth=a%2Bb" in url
    assert "media_id" not in url
    with_id = build_media_upload_url("h.example", "/p", "a", b"\x00\x01", "9")
    assert with_id.endswith("&media_id=9")


def test_assert_media_upload_status_accepts_2xx() -> None:
    assert_media_upload_status(200, "label")
    with pytest.raises(ValueError, match="label failed with status 500"):
        assert_media_upload_status(500, "label")


def test_parse_media_upload_json_body_round_trip() -> None:
    assert parse_media_upload_json_body(b'{"a": 1}', "label") == {"a": 1}
    with pytest.raises(ValueError, match="invalid json"):
        parse_media_upload_json_body(b"nope", "label")


def test_is_readable_stream_detects_file_like() -> None:
    assert is_readable_stream(io.BytesIO(b"x")) is True
    assert is_readable_stream(b"x") is False
    assert is_readable_stream("path") is False


async def test_read_file_head_and_temp_file_helpers(tmp_path: Any) -> None:
    target = tmp_path / "media.bin"
    target.write_bytes(bytes(range(256)))
    head = await read_file_head(str(target), 10)
    assert head == bytes(range(10))

    spilled = await stream_to_temp_file(io.BytesIO(b"spilled"))
    assert open(spilled, "rb").read() == b"spilled"
    await cleanup_temp_file(spilled)

    with pytest.raises(ValueError, match="media file not found"):
        await assert_readable_file(str(tmp_path / "missing.bin"))
    await assert_readable_file(str(target))


async def test_resolve_media_inputs_handles_shapes(tmp_path: Any) -> None:
    target = tmp_path / "media.bin"
    target.write_bytes(b"data-bytes")
    resolved = await resolve_media_inputs(False, str(target))
    assert resolved["processor_input"] == str(target)
    resolved["upload_media"].close()

    stream = io.BytesIO(b"streamed")
    resolved = await resolve_media_inputs(True, stream)
    assert resolved["temp_file_path"] is not None
    resolved["upload_media"].close()
    await cleanup_temp_file(resolved["temp_file_path"])

    resolved = await resolve_media_inputs(False, b"raw")
    assert resolved["upload_media"] == b"raw"


def _image_content(**overrides: Any) -> SimpleNamespace:
    fields: dict[str, Any] = {
        "type": "image",
        "jpeg_thumbnail": None,
        "png_thumbnail": None,
        "seconds": None,
        "width": None,
        "height": None,
        "waveform": None,
        "ptt": None,
        "is_animated": None,
    }
    fields.update(overrides)
    return SimpleNamespace(**fields)


def _processor(**methods: Any) -> SimpleNamespace:
    return SimpleNamespace(**methods)


def test_media_processing_predicates() -> None:
    assert should_generate_thumbnail(None, _image_content()) is False
    media = WaMediaOptions(
        processor=_processor(generate_image_thumbnail=lambda *a: None)
    )
    assert should_generate_thumbnail(media, _image_content()) is True
    assert (
        should_generate_thumbnail(media, _image_content(jpeg_thumbnail=b"x")) is False
    )
    assert should_probe_media(media, _image_content()) is False
    assert should_generate_waveform(media, _image_content()) is False
    assert should_normalize_voice_note(media, _image_content()) is False
    assert should_generate_sticker_thumbnail(media, _image_content()) is False
    assert has_media_processing_tasks(media, _image_content()) is True
    assert has_media_processing_tasks(None, _image_content()) is False


async def test_run_media_processor_runs_thumbnail_and_probe() -> None:
    async def _thumb(input: Any, max_edge: int, ctx: Any) -> dict[str, Any]:
        assert max_edge == 100
        return {"jpeg_thumbnail": b"thumb", "width": 10, "height": 20}

    async def _probe(input: Any, ctx: Any) -> dict[str, Any]:
        return {"duration_seconds": 42.9, "width": 640, "height": 480}

    media = WaMediaOptions(
        processor=_processor(generate_video_thumbnail=_thumb, probe_media=_probe)
    )
    content = _image_content(type="video")
    result = await run_media_processor(media, b"bytes", content, create_noop_logger())
    assert result.jpeg_thumbnail == b"thumb"
    assert result.seconds == 42
    assert result.width == 640
    assert isinstance(result, ProcessedMediaFields)


async def test_run_media_processor_skips_without_tasks() -> None:
    result = await run_media_processor(
        None, b"bytes", _image_content(), create_noop_logger()
    )
    assert result == ProcessedMediaFields()


def test_get_scoped_media_logger_caches_per_parent() -> None:
    parent = create_noop_logger()
    assert get_scoped_media_logger(parent) is get_scoped_media_logger(parent)


class _UploadResponse:
    status = 201


class _UploadTransfer:
    def __init__(self) -> None:
        self.seen: dict[str, Any] = {}

    async def upload_stream(self, **kwargs: Any) -> Any:
        self.seen.update(kwargs)
        return _UploadResponse()

    async def read_response_bytes(self, response: Any) -> bytes:
        return json.dumps({"url": "https://cdn/x", "direct_path": "/x"}).encode()


async def test_perform_plaintext_media_upload_with_bytes_source() -> None:
    transfer = _UploadTransfer()
    conn = SimpleNamespace(
        auth="tok", hosts=[SimpleNamespace(hostname="h", is_fallback=False)]
    )
    result = await perform_plaintext_media_upload(
        transfer,  # type: ignore[arg-type]
        conn,
        b"payload-bytes",
        "/newsletter/newsletter-image",
        "image/jpeg",
    )
    assert result["status"] == 201
    assert (
        result["response_bytes"]
        == json.dumps({"url": "https://cdn/x", "direct_path": "/x"}).encode()
    )
    assert result["byte_length"] == len(b"payload-bytes")
    assert len(result["file_sha256"]) == 32
    assert transfer.seen["content_type"] == "image/jpeg"

    with pytest.raises(ValueError, match="unsupported source type"):
        await perform_plaintext_media_upload(
            transfer,  # type: ignore[arg-type]
            conn,
            123,  # type: ignore[arg-type]
            "/p",
        )


async def test_download_media_message_uses_payload_and_transfer() -> None:
    seen: dict[str, Any] = {}

    class _Transfer:
        async def download_and_decrypt(self, **kwargs: Any) -> bytes:
            seen.update(kwargs)
            return b"decrypted"

    message = {
        "imageMessage": {
            "directPath": "/d",
            "mediaKey": bytes([1]) * 32,
            "fileSha256": bytes([2]) * 32,
            "fileEncSha256": bytes([3]) * 32,
            "mimetype": "image/jpeg",
        }
    }
    data = await download_media_message(
        message,
        WaDownloadMediaOptions(timeout_ms=1000),
        _Transfer(),  # type: ignore[arg-type]
    )
    assert data == b"decrypted"
    assert seen["direct_path"] == "/d"

    with pytest.raises(ValueError, match="no downloadable media"):
        await download_media_message(
            {"conversation": "hi"},
            None,
            _Transfer(),  # type: ignore[arg-type]
        )
