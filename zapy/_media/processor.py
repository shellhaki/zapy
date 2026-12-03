"""Media processor interfaces (mirrors ``src/media/processor.ts``).

The member names follow the ``zapy._client.media`` snake_case contract
(the landed port of ``src/client/media.ts``), so the two ``Protocol``
shapes stay structurally identical; see that module for the runner.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, BinaryIO, Protocol

from zapy._infra.log import Logger

WaMediaProcessorInput = bytes | str | BinaryIO


@dataclass(frozen=True, slots=True)
class WaMediaProcessorCallContext:
    """Per-call context the runtime passes to every processor method."""

    logger: Logger | None = None


@dataclass(frozen=True, slots=True)
class WaMediaProcessorImageResult:
    """Thumbnail plus dimensions from an image/video probe."""

    jpeg_thumbnail: bytes = b""
    width: int = 0
    height: int = 0


@dataclass(frozen=True, slots=True)
class WaMediaProcessorStickerThumbnailResult:
    """Thumbnail plus dimensions from a sticker probe."""

    png_thumbnail: bytes = b""
    width: int = 0
    height: int = 0


@dataclass(frozen=True, slots=True)
class WaMediaProcessorProbeResult:
    """Duration/dimensions from a media probe."""

    duration_seconds: float | None = None
    width: int | None = None
    height: int | None = None


@dataclass(frozen=True, slots=True)
class WaMediaProcessorWaveformResult:
    """Waveform plus duration from an audio probe."""

    waveform: bytes = b""
    duration_seconds: float = 0.0


class WaMediaProcessor(Protocol):
    """Optional per-call media hooks (mirrors ``WaMediaProcessor``)."""

    async def generate_image_thumbnail(
        self, input: WaMediaProcessorInput, max_edge: int, ctx: Any = None
    ) -> WaMediaProcessorImageResult | None: ...

    async def generate_video_thumbnail(
        self, input: WaMediaProcessorInput, max_edge: int, ctx: Any = None
    ) -> WaMediaProcessorImageResult | None: ...

    async def probe_media(
        self, input: WaMediaProcessorInput, ctx: Any = None
    ) -> WaMediaProcessorProbeResult | None: ...

    async def compute_waveform(
        self, input: WaMediaProcessorInput, ctx: Any = None
    ) -> WaMediaProcessorWaveformResult | None: ...

    async def normalize_voice_note(
        self, input: WaMediaProcessorInput, ctx: Any = None
    ) -> BinaryIO | None: ...

    async def generate_sticker_thumbnail(
        self, input: WaMediaProcessorInput, max_edge: int, ctx: Any = None
    ) -> WaMediaProcessorStickerThumbnailResult | None: ...

    async def detect_mimetype(
        self, input: str | bytes, ctx: Any = None
    ) -> str | None: ...


__all__ = [
    "WaMediaProcessor",
    "WaMediaProcessorCallContext",
    "WaMediaProcessorImageResult",
    "WaMediaProcessorInput",
    "WaMediaProcessorProbeResult",
    "WaMediaProcessorStickerThumbnailResult",
    "WaMediaProcessorWaveformResult",
]
