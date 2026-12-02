"""Client media helpers (mirrors ``src/client/media.ts``).

The media transfer client (``src/media``) belongs to another worker, so this
module works against the structural :class:`WaClientMediaTransfer` protocol.
``download_media_message`` returns the decrypted bytes (the oracle returns a
live ``Readable``); pass ``stream=True``-style callers should use the transfer
client directly.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import random
import tempfile
import urllib.parse
import weakref
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, BinaryIO, Protocol, cast

from zapy._infra.log import Logger
from zapy._message.encode.content import MessageDict
from zapy._message.encode.media_payload import resolve_media_payload
from zapy._util.primitives import to_error

_logger = logging.getLogger("zapy._client.media")

IMAGE_THUMB_MAX_EDGE: int = 100
VIDEO_THUMB_MAX_EDGE: int = 100
STICKER_THUMB_MAX_EDGE: int = 100

MEDIA_UPLOAD_ID_MAX: int = 281_474_976_710_655


@dataclass(frozen=True, slots=True)
class ProcessedMediaFields:
    """Derived media fields (mirrors ``ProcessedMediaFields``)."""

    jpeg_thumbnail: bytes | None = None
    png_thumbnail: bytes | None = None
    width: int | None = None
    height: int | None = None
    seconds: int | None = None
    waveform: bytes | None = None
    is_animated: bool | None = None
    first_frame_length: int | None = None


@dataclass(frozen=True, slots=True)
class WebpAnimInfo:
    """WebP animation probe result."""

    is_animated: bool = True
    first_frame_length: int = 0


@dataclass(frozen=True, slots=True)
class StreamFileMetrics:
    """SHA-256 + length of an uploaded stream."""

    file_sha256: bytes
    byte_length: int


@dataclass(frozen=True, slots=True)
class WaMediaProcessorCallContext:
    """Per-call processor context (mirrors ``WaMediaProcessorCallContext``)."""

    logger: Any = None


class WaMediaProcessor(Protocol):
    """Structural media processor (mirrors ``WaMediaProcessor``)."""

    async def generate_image_thumbnail(
        self, input: Any, max_edge: int, ctx: Any = None
    ) -> Any | None: ...
    async def generate_video_thumbnail(
        self, input: Any, max_edge: int, ctx: Any = None
    ) -> Any | None: ...
    async def probe_media(self, input: Any, ctx: Any = None) -> Any | None: ...
    async def compute_waveform(self, input: Any, ctx: Any = None) -> Any | None: ...
    async def generate_sticker_thumbnail(
        self, input: Any, max_edge: int, ctx: Any = None
    ) -> Any | None: ...
    async def normalize_voice_note(self, input: Any, ctx: Any = None) -> Any | None: ...
    async def detect_mimetype(self, input: Any, ctx: Any = None) -> str | None: ...


@dataclass(frozen=True, slots=True)
class WaMediaOptions:
    """Media handling tuning (mirrors ``WaMediaOptions``)."""

    processor: WaMediaProcessor | None = None
    generate_thumbnail: bool | None = None
    generate_probe: bool | None = None
    generate_waveform: bool | None = None
    generate_sticker_thumbnail: bool | None = None
    normalize_voice_note: bool | None = None


@dataclass(frozen=True, slots=True)
class WaDownloadMediaOptions:
    """Download tuning (mirrors ``WaDownloadMediaOptions``)."""

    max_bytes: int | None = None
    timeout_ms: int | None = None
    signal: Any | None = None
    transfer: Any | None = None
    proxy: Any | None = None


class WaClientMediaTransfer(Protocol):
    """Transfer leg used by the client media helpers."""

    async def upload_stream(
        self,
        *,
        url: str,
        body: Any,
        content_length: int,
        content_type: str | None = None,
    ) -> Any: ...

    async def read_response_bytes(self, response: Any) -> bytes: ...

    async def download_and_decrypt(
        self,
        *,
        direct_path: str,
        media_type: str,
        media_key: bytes,
        file_sha256: bytes | None = None,
        file_enc_sha256: bytes | None = None,
        timeout_ms: int | None = None,
        max_bytes: int | None = None,
    ) -> bytes: ...


async def read_file_head(file_path: str, byte_count: int) -> bytes:
    """Read the first ``byte_count`` bytes of ``file_path``."""

    def _read() -> bytes:
        with open(file_path, "rb") as handle:
            return handle.read(byte_count)

    return await asyncio.to_thread(_read)


def parse_webp_animation(data: bytes | bytearray) -> WebpAnimInfo | None:
    """Detect an animated WebP and the length of its first frame."""
    raw = bytes(data)
    RIFF_HEADER_SIZE = 12
    CHUNK_HEADER_SIZE = 8
    if len(raw) < RIFF_HEADER_SIZE + CHUNK_HEADER_SIZE:
        return None
    offset = RIFF_HEADER_SIZE
    if raw[offset : offset + 4] != b"VP8X":
        return None
    offset += CHUNK_HEADER_SIZE + 10

    while offset + CHUNK_HEADER_SIZE <= len(raw):
        is_anmf = raw[offset : offset + 4] == b"ANMF"
        size_offset = offset + 4
        if size_offset + 4 > len(raw):
            return None
        chunk_size = int.from_bytes(raw[size_offset : size_offset + 4], "little")
        if chunk_size % 2 != 0:
            chunk_size += 1
        next_offset = offset + CHUNK_HEADER_SIZE + chunk_size
        if next_offset <= offset or next_offset > len(raw):
            return None
        if is_anmf:
            return WebpAnimInfo(is_animated=True, first_frame_length=next_offset)
        offset = next_offset
    return None


def is_readable_stream(value: Any) -> bool:
    """Return whether ``value`` behaves like a binary read stream."""
    return hasattr(value, "read") and callable(value.read)


async def stream_to_temp_file(source: BinaryIO) -> str:
    """Spill ``source`` to a temp file; returns its path."""

    def _spill() -> str:
        fd, path = tempfile.mkstemp(prefix="zapy-media-")
        try:
            with os.fdopen(fd, "wb") as handle:
                while True:
                    chunk = source.read(65536)
                    if not chunk:
                        break
                    handle.write(chunk)
        except BaseException:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        return path

    return await asyncio.to_thread(_spill)


async def cleanup_temp_file(file_path: str) -> None:
    """Remove a temp file, ignoring missing paths."""
    try:
        await asyncio.to_thread(os.unlink, file_path)
    except OSError:
        pass


def _close_quietly(handle: BinaryIO) -> None:
    try:
        handle.close()
    except OSError:
        pass


def _sha256_size(body: bytes) -> StreamFileMetrics:
    return StreamFileMetrics(
        file_sha256=hashlib.sha256(body).digest(), byte_length=len(body)
    )


async def stream_to_temp_file_with_sha256(
    source: BinaryIO,
) -> tuple[str, StreamFileMetrics]:
    """Spill ``source`` to a temp file while hashing it."""

    def _spill() -> tuple[str, StreamFileMetrics]:
        digest = hashlib.sha256()
        byte_length = 0
        fd, path = tempfile.mkstemp(prefix="zapy-media-")
        try:
            with os.fdopen(fd, "wb") as handle:
                while True:
                    chunk = source.read(65536)
                    if not chunk:
                        break
                    digest.update(bytes(chunk))
                    byte_length += len(chunk)
                    handle.write(chunk)
        except BaseException:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        return path, StreamFileMetrics(
            file_sha256=digest.digest(), byte_length=byte_length
        )

    return await asyncio.to_thread(_spill)


WaUploadMediaSource = bytes | str | BinaryIO


def _host_name(host: Any) -> str | None:
    name = (
        host.get("hostname")
        if isinstance(host, dict)
        else getattr(host, "hostname", None)
    )
    return name if isinstance(name, str) else None


def _host_fallback(host: Any) -> bool:
    if isinstance(host, dict):
        return bool(host.get("is_fallback", False))
    return bool(getattr(host, "is_fallback", False))


def select_media_upload_host(media_conn: Any) -> str:
    """Pick the first non-fallback upload host (mirrors the TS helper)."""
    hosts = getattr(media_conn, "hosts", [])
    for host in hosts:
        hostname = _host_name(host)
        if hostname and not _host_fallback(host):
            return hostname
    if hosts:
        hostname = _host_name(hosts[0])
        if hostname:
            return hostname
    raise ValueError("media conn has no upload hosts")


def build_media_upload_url(
    host: str,
    path: str,
    auth: str,
    file_sha256: bytes,
    media_id: str | None = None,
) -> str:
    """Build the plaintext upload URL (mirrors ``buildMediaUploadUrl``)."""
    hash_token = base64.urlsafe_b64encode(bytes(file_sha256)).decode("ascii")
    base = (
        f"https://{host}{path}/{hash_token}"
        f"?auth={urllib.parse.quote(auth, safe='')}"
        f"&token={urllib.parse.quote(hash_token, safe='')}"
    )
    return base if media_id is None else f"{base}&media_id={media_id}"


def assert_media_upload_status(status: int, label: str) -> None:
    """Throw unless the upload status is 2xx (mirrors the TS helper)."""
    if status < 200 or status >= 300:
        raise ValueError(f"{label} failed with status {status}")


def parse_media_upload_json_body(body: bytes, label: str) -> Any:
    """Parse an upload JSON body (mirrors ``parseMediaUploadJsonBody``)."""
    try:
        return json.loads(bytes(body).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError(f"{label} returned invalid json: {to_error(error)}") from error


async def perform_plaintext_media_upload(
    media_transfer: WaClientMediaTransfer,
    media_conn: Any,
    source: WaUploadMediaSource,
    path: str,
    mimetype: str | None = None,
    log_label: str = "sending media upload",
    logger: Any = None,
) -> dict[str, Any]:
    """Upload plaintext media; returns response bytes plus file metrics."""
    metrics: StreamFileMetrics | None = None
    body: bytes | BinaryIO
    cleanup: Callable[[], Awaitable[None]] | None = None
    if isinstance(source, (bytes, bytearray)):
        raw = bytes(source)
        metrics = _sha256_size(raw)
        body = raw
    elif isinstance(source, str):
        await assert_readable_file(source)
        handle = open(source, "rb")
        temp_path, metrics = await stream_to_temp_file_with_sha256(handle)
        handle.close()

        def _open_temp() -> BinaryIO:
            return open(temp_path, "rb")

        temp_handle: BinaryIO = await asyncio.to_thread(_open_temp)
        body = temp_handle

        async def _cleanup_temp() -> None:
            _close_quietly(temp_handle)
            await cleanup_temp_file(temp_path)

        cleanup = _cleanup_temp
    elif is_readable_stream(source):
        temp_path, metrics = await stream_to_temp_file_with_sha256(source)
        stream_handle: BinaryIO = await asyncio.to_thread(open, temp_path, "rb")
        body = stream_handle

        async def _cleanup_stream() -> None:
            _close_quietly(stream_handle)
            await cleanup_temp_file(temp_path)

        cleanup = _cleanup_stream
    else:
        raise ValueError("media upload received unsupported source type")
    try:
        assert metrics is not None
        host = select_media_upload_host(media_conn)
        media_id = str(random.randint(0, MEDIA_UPLOAD_ID_MAX))
        raw_auth = (
            media_conn.get("auth")
            if isinstance(media_conn, dict)
            else getattr(media_conn, "auth", "")
        )
        auth = raw_auth if isinstance(raw_auth, str) else ""
        url = build_media_upload_url(host, path, auth, metrics.file_sha256, media_id)
        if logger is None:
            _logger.debug("%s to %s (%d bytes)", log_label, host, metrics.byte_length)
        else:
            _log_debug(
                logger,
                log_label,
                {"host": host, "path": path, "size": metrics.byte_length},
            )
        response = await media_transfer.upload_stream(
            url=url,
            body=body,
            content_length=metrics.byte_length,
            content_type=mimetype,
        )
        response_bytes = await media_transfer.read_response_bytes(response)
        return {
            "response_bytes": response_bytes,
            "status": getattr(response, "status", 200),
            "file_sha256": metrics.file_sha256,
            "byte_length": metrics.byte_length,
            "media_id": media_id,
        }
    finally:
        if cleanup is not None:
            await cleanup()


def _log_debug(logger: Any, message: str, context: dict[str, Any]) -> None:
    debug = getattr(logger, "debug", None)
    if callable(debug):
        try:
            debug(message, context)
            return
        except TypeError:
            pass
    _logger.debug("%s %s", message, context)


async def assert_readable_file(file_path: str) -> None:
    """Throw unless ``file_path`` is a readable regular file."""

    def _check() -> None:
        if not os.path.isfile(file_path):
            if not os.path.exists(file_path):
                raise ValueError(f"media file not found: {file_path}")
            raise ValueError(f"media path is not a regular file: {file_path}")

    await asyncio.to_thread(_check)


async def resolve_media_inputs(
    should_process: bool, raw: bytes | BinaryIO | str
) -> dict[str, Any]:
    """Resolve upload/processor inputs (mirrors ``resolveMediaInputs``)."""
    if isinstance(raw, str):
        await assert_readable_file(raw)

        def _open() -> BinaryIO:
            return open(raw, "rb")

        return {
            "processor_input": raw,
            "upload_media": await asyncio.to_thread(_open),
        }
    if isinstance(raw, (bytes, bytearray)):
        raw_bytes = bytes(raw)
        return {"processor_input": raw_bytes, "upload_media": raw_bytes}
    if is_readable_stream(raw):
        stream = raw
        if should_process:
            temp_file_path = await stream_to_temp_file(stream)

            def _open_temp() -> BinaryIO:
                return open(temp_file_path, "rb")

            return {
                "processor_input": temp_file_path,
                "upload_media": await asyncio.to_thread(_open_temp),
                "temp_file_path": temp_file_path,
            }
        return {"upload_media": stream}
    raise ValueError("media resolve received unsupported source type")


def _content_type(content: Any) -> str | None:
    raw = (
        content.get("type")
        if isinstance(content, dict)
        else getattr(content, "type", None)
    )
    return raw if isinstance(raw, str) else None


def _processor_fn(
    processor: WaMediaProcessor, name: str
) -> Callable[..., Awaitable[Any]] | None:
    """Fetch an optional processor hook as a typed callable."""
    fn = getattr(processor, name, None)
    if callable(fn):
        return cast(Callable[..., Awaitable[Any]], fn)
    return None


def _read_field(source: Any, name: str) -> Any:
    """Read a result field off a dict or an object (calling zero-arg methods)."""
    raw = source.get(name) if isinstance(source, dict) else getattr(source, name, None)
    if callable(raw):
        return cast(Callable[[], Any], raw)()
    return raw


def _content_field(content: Any, name: str) -> Any:
    if isinstance(content, dict):
        return content.get(name)
    return getattr(content, name, None)


def should_generate_thumbnail(media: WaMediaOptions | None, content: Any) -> bool:
    """Mirror the TS ``shouldGenerateThumbnail`` predicate."""
    if media is None or media.processor is None or media.generate_thumbnail is False:
        return False
    content_type = _content_type(content)
    processor = media.processor
    if content_type == "image":
        return (
            _content_field(content, "jpeg_thumbnail") is None
            and _processor_fn(processor, "generate_image_thumbnail") is not None
        )
    if content_type in ("video", "ptv"):
        return (
            _content_field(content, "jpeg_thumbnail") is None
            and _processor_fn(processor, "generate_video_thumbnail") is not None
        )
    if content_type == "document":
        return _processor_fn(processor, "generate_image_thumbnail") is not None
    return False


def should_probe_media(media: WaMediaOptions | None, content: Any) -> bool:
    """Mirror the TS ``shouldProbeMedia`` predicate."""
    if media is None or media.processor is None or media.generate_probe is False:
        return False
    processor = media.processor
    if _processor_fn(processor, "probe_media") is None:
        return False
    content_type = _content_type(content)
    if content_type in ("video", "ptv"):
        return (
            _content_field(content, "seconds") is None
            or _content_field(content, "width") is None
            or _content_field(content, "height") is None
        )
    if content_type == "audio":
        return _content_field(content, "seconds") is None
    return False


def should_generate_waveform(media: WaMediaOptions | None, content: Any) -> bool:
    """Mirror the TS ``shouldGenerateWaveform`` predicate."""
    if media is None or media.processor is None or media.generate_waveform is False:
        return False
    return (
        _processor_fn(media.processor, "compute_waveform") is not None
        and _content_type(content) == "audio"
        and _content_field(content, "waveform") is None
    )


def should_normalize_voice_note(media: WaMediaOptions | None, content: Any) -> bool:
    """Mirror the TS ``shouldNormalizeVoiceNote`` guard."""
    return (
        media is not None
        and media.processor is not None
        and _processor_fn(media.processor, "normalize_voice_note") is not None
        and media.normalize_voice_note is True
        and _content_type(content) == "audio"
        and _content_field(content, "ptt") is True
    )


def should_generate_sticker_thumbnail(
    media: WaMediaOptions | None, content: Any
) -> bool:
    """Mirror the TS sticker-thumbnail predicate."""
    if media is None or media.processor is None:
        return False
    if media.generate_sticker_thumbnail is False:
        return False
    return (
        _content_type(content) == "sticker"
        and _content_field(content, "png_thumbnail") is None
        and _processor_fn(media.processor, "generate_sticker_thumbnail") is not None
    )


def has_media_processing_tasks(media: WaMediaOptions | None, content: Any) -> bool:
    """Return whether any processor step applies (mirrors the TS helper)."""
    return (
        should_generate_thumbnail(media, content)
        or should_probe_media(media, content)
        or should_generate_waveform(media, content)
        or should_generate_sticker_thumbnail(media, content)
    )


_scoped_media_logger_cache: weakref.WeakKeyDictionary[Any, Logger] = (
    weakref.WeakKeyDictionary()
)


def get_scoped_media_logger(parent: Logger) -> Logger:
    """Return the cached ``scope=media-utils`` child logger for ``parent``."""
    cached = _scoped_media_logger_cache.get(parent)
    if cached is not None:
        return cached
    scoped = parent.child({"scope": "media-utils"})
    _scoped_media_logger_cache[parent] = scoped
    return scoped


async def _run_processor_step(
    step: str, content: Any, logger: Logger, fn: Callable[[], Awaitable[Any]]
) -> Any | None:
    try:
        return await fn()
    except Exception as error:
        logger.error(
            "media processor step failed, skipping step",
            {
                "type": _content_type(content),
                "step": step,
                "message": str(to_error(error)),
            },
        )
        return None


async def run_media_processor(
    media: WaMediaOptions | None,
    input: bytes | str | None,
    content: Any,
    logger: Logger,
) -> ProcessedMediaFields:
    """Run thumbnail/probe/waveform/sticker steps (mirrors ``runMediaProcessor``)."""
    processor = media.processor if media is not None else None
    if (
        processor is None
        or not has_media_processing_tasks(media, content)
        or input is None
    ):
        return ProcessedMediaFields()

    result: dict[str, Any] = {
        "jpeg_thumbnail": None,
        "png_thumbnail": None,
        "width": None,
        "height": None,
        "seconds": None,
        "waveform": None,
        "is_animated": None,
        "first_frame_length": None,
    }
    ctx = WaMediaProcessorCallContext(logger=get_scoped_media_logger(logger))

    content_type = _content_type(content)
    is_video = content_type in ("video", "ptv")
    thumb_max_edge = VIDEO_THUMB_MAX_EDGE if is_video else IMAGE_THUMB_MAX_EDGE
    thumb_fn = _processor_fn(
        processor,
        "generate_video_thumbnail" if is_video else "generate_image_thumbnail",
    )

    async def _run_thumb() -> Any | None:
        assert thumb_fn is not None
        return await thumb_fn(input, thumb_max_edge, ctx)

    async def _run_probe() -> Any | None:
        assert probe_fn is not None
        return await probe_fn(input, ctx)

    thumb_task = (
        _run_processor_step("thumbnail", content, logger, _run_thumb)
        if should_generate_thumbnail(media, content) and thumb_fn is not None
        else None
    )
    probe_fn = _processor_fn(processor, "probe_media")
    probe_task = (
        _run_processor_step("probe", content, logger, _run_probe)
        if should_probe_media(media, content) and probe_fn is not None
        else None
    )

    thumb, probe = None, None
    if thumb_task is not None or probe_task is not None:
        thumb, probe = await asyncio.gather(
            thumb_task or asyncio.sleep(0, result=None),
            probe_task or asyncio.sleep(0, result=None),
        )

    if thumb:
        result["jpeg_thumbnail"] = _read_field(thumb, "jpeg_thumbnail")
        if not is_video and not probe:
            result["width"] = _read_field(thumb, "width")
            result["height"] = _read_field(thumb, "height")

    if probe:
        duration = _read_field(probe, "duration_seconds") or _read_field(
            probe, "durationSeconds"
        )
        if duration is not None and _content_field(content, "seconds") is None:
            result["seconds"] = int(duration)
        if _content_field(content, "width") is None:
            width = _read_field(probe, "width")
            if width is not None:
                result["width"] = width
        if _content_field(content, "height") is None:
            height = _read_field(probe, "height")
            if height is not None:
                result["height"] = height

    if should_generate_waveform(media, content):
        waveform_fn = _processor_fn(processor, "compute_waveform")

        async def _run_waveform() -> Any | None:
            assert waveform_fn is not None
            return await waveform_fn(input, ctx)

        waveform_result = (
            await _run_processor_step("waveform", content, logger, _run_waveform)
            if waveform_fn is not None
            else None
        )
        if waveform_result:
            result["waveform"] = _read_field(waveform_result, "waveform")
            duration = _read_field(waveform_result, "duration_seconds") or _read_field(
                waveform_result, "durationSeconds"
            )
            if (
                result["seconds"] is None
                and _content_field(content, "seconds") is None
                and duration is not None
            ):
                result["seconds"] = int(duration)

    if content_type == "sticker":
        if should_generate_sticker_thumbnail(media, content):
            sticker_fn = _processor_fn(processor, "generate_sticker_thumbnail")

            async def _run_sticker_thumb() -> Any | None:
                assert sticker_fn is not None
                return await sticker_fn(input, STICKER_THUMB_MAX_EDGE, ctx)

            sticker_thumb = (
                await _run_processor_step(
                    "stickerThumbnail", content, logger, _run_sticker_thumb
                )
                if sticker_fn is not None
                else None
            )
            if sticker_thumb:
                result["png_thumbnail"] = _read_field(sticker_thumb, "png_thumbnail")
                result["width"] = _read_field(sticker_thumb, "width")
                result["height"] = _read_field(sticker_thumb, "height")
        if _content_field(content, "is_animated") is None:
            header = (
                await read_file_head(input, 100) if isinstance(input, str) else input
            )
            anim = parse_webp_animation(header)
            if anim is not None:
                result["is_animated"] = True
                result["first_frame_length"] = anim.first_frame_length
            else:
                result["is_animated"] = False

    return ProcessedMediaFields(**result)


async def download_media_message(
    source: MessageDict | dict[str, Any],
    options: WaDownloadMediaOptions | None = None,
    transfer: WaClientMediaTransfer | None = None,
) -> bytes:
    """Download and decrypt message media (mirrors ``downloadMediaMessage``).

    Returns the decrypted bytes; ``options.transfer`` (or ``transfer``)
    supplies the transfer leg.
    """
    opts = options or WaDownloadMediaOptions()
    if isinstance(source, dict):
        message: MessageDict | None = source
    else:
        message = getattr(source, "message", None)
    payload = resolve_media_payload(message)
    if payload is None:
        raise ValueError("message has no downloadable media")
    active = transfer or opts.transfer
    if active is None:
        raise ValueError("download_media_message requires a transfer client")
    return await active.download_and_decrypt(
        direct_path=payload.direct_path,
        media_type=str(payload.media_type),
        media_key=bytes(payload.media_key),
        file_sha256=payload.file_sha256,
        file_enc_sha256=payload.file_enc_sha256,
        timeout_ms=opts.timeout_ms,
        max_bytes=opts.max_bytes,
    )


__all__: list[str] = [
    "IMAGE_THUMB_MAX_EDGE",
    "MEDIA_UPLOAD_ID_MAX",
    "STICKER_THUMB_MAX_EDGE",
    "VIDEO_THUMB_MAX_EDGE",
    "ProcessedMediaFields",
    "StreamFileMetrics",
    "WaClientMediaTransfer",
    "WaDownloadMediaOptions",
    "WaMediaOptions",
    "WaMediaProcessor",
    "WaMediaProcessorCallContext",
    "WaUploadMediaSource",
    "WebpAnimInfo",
    "assert_media_upload_status",
    "assert_readable_file",
    "build_media_upload_url",
    "cleanup_temp_file",
    "download_media_message",
    "get_scoped_media_logger",
    "has_media_processing_tasks",
    "is_readable_stream",
    "parse_media_upload_json_body",
    "parse_webp_animation",
    "perform_plaintext_media_upload",
    "read_file_head",
    "resolve_media_inputs",
    "run_media_processor",
    "select_media_upload_host",
    "should_generate_sticker_thumbnail",
    "should_generate_thumbnail",
    "should_generate_waveform",
    "should_normalize_voice_note",
    "should_probe_media",
    "stream_to_temp_file",
    "stream_to_temp_file_with_sha256",
]
