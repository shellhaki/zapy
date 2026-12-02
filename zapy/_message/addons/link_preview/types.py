"""Link-preview record types (mirrors ``src/message/addons/link-preview/types.ts``)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, BinaryIO, Protocol

from zapy._infra.log import Logger
from zapy._proto import WAProto_pb2

WaLinkPreviewType = int
"""Preview kind, matching ``ExtendedTextMessage.PreviewType`` (``NONE``/``VIDEO``)."""

PREVIEW_TYPE_NONE: WaLinkPreviewType = (
    WAProto_pb2.Message.ExtendedTextMessage.PreviewType.Value("NONE")
)
PREVIEW_TYPE_VIDEO: WaLinkPreviewType = (
    WAProto_pb2.Message.ExtendedTextMessage.PreviewType.Value("VIDEO")
)


@dataclass(frozen=True, slots=True)
class WaLinkPreviewThumbnailBytes:
    """Inline thumbnail bytes with optional intrinsic dimensions."""

    bytes: bytes
    width: int | None = None
    height: int | None = None


@dataclass(frozen=True, slots=True)
class WaLinkPreviewThumbnailStream:
    """Large thumbnail kept as a stream for deferred upload."""

    stream: BinaryIO
    content_length: int
    width: int | None = None
    height: int | None = None


WaLinkPreviewThumbnailInput = WaLinkPreviewThumbnailBytes | WaLinkPreviewThumbnailStream
"""Either inline thumbnail bytes or a stream of the thumbnail body."""


@dataclass(frozen=True, slots=True)
class WaLinkPreviewOverride:
    """Caller-supplied preview fields that skip fetching."""

    matched_text: str | None = None
    title: str | None = None
    description: str | None = None
    preview_type: WaLinkPreviewType | None = None
    thumbnail: WaLinkPreviewThumbnailInput | None = None


@dataclass(frozen=True, slots=True)
class WaLinkPreviewResolved:
    """Fetched (or overridden) preview for one detected link."""

    matched_text: str
    preview_type: WaLinkPreviewType
    title: str | None = None
    description: str | None = None
    thumbnail: WaLinkPreviewThumbnailInput | None = None


@dataclass(frozen=True, slots=True)
class WaLinkPreviewFetchInput:
    """Input to ``WaLinkPreviewFetcher.fetch``."""

    url: str
    matched_text: str
    logger: Logger
    signal: Any | None = None


class WaLinkPreviewFetcher(Protocol):
    """Resolves one URL to a preview (mirrors ``WaLinkPreviewFetcher``)."""

    async def fetch(
        self, fetch_input: WaLinkPreviewFetchInput
    ) -> WaLinkPreviewResolved | None: ...


@dataclass(frozen=True, slots=True)
class WaLinkPreviewOptions:
    """Addon-level options (mirrors ``WaLinkPreviewOptions``, minus transport).

    Proxying lives inside the injected download function, so there is no
    ``proxy`` field here.
    """

    enabled: bool | None = None
    fetch_timeout_ms: float | None = None
    upload_hq_thumbnail: bool | None = None
    allow_private_hosts: bool | None = None
    max_html_bytes: int | None = None
    max_thumbnail_bytes: int | None = None
    user_agent: str | None = None
    fetcher: WaLinkPreviewFetcher | None = None
