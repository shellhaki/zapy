"""Link-preview addon (mirrors ``src/message/addons/link-preview/``)."""

from __future__ import annotations

from zapy._message.addons.link_preview.builder import (
    WaLinkPreviewThumbnailFields,
    build_extended_text_with_preview,
)
from zapy._message.addons.link_preview.detect import WaDetectedLink, find_first_link
from zapy._message.addons.link_preview.fetcher import (
    DefaultLinkPreviewFetcher,
    DefaultLinkPreviewFetcherOptions,
    LinkPreviewDownloadFn,
    LinkPreviewDownloadRequest,
    LinkPreviewDownloadResponse,
    create_default_link_preview_fetcher,
)
from zapy._message.addons.link_preview.types import (
    PREVIEW_TYPE_NONE,
    PREVIEW_TYPE_VIDEO,
    WaLinkPreviewFetchInput,
    WaLinkPreviewFetcher,
    WaLinkPreviewOptions,
    WaLinkPreviewOverride,
    WaLinkPreviewResolved,
    WaLinkPreviewThumbnailBytes,
    WaLinkPreviewThumbnailInput,
    WaLinkPreviewThumbnailStream,
    WaLinkPreviewType,
)

__all__ = [
    "PREVIEW_TYPE_NONE",
    "PREVIEW_TYPE_VIDEO",
    "DefaultLinkPreviewFetcher",
    "DefaultLinkPreviewFetcherOptions",
    "LinkPreviewDownloadFn",
    "LinkPreviewDownloadRequest",
    "LinkPreviewDownloadResponse",
    "WaDetectedLink",
    "WaLinkPreviewFetchInput",
    "WaLinkPreviewFetcher",
    "WaLinkPreviewOptions",
    "WaLinkPreviewOverride",
    "WaLinkPreviewResolved",
    "WaLinkPreviewThumbnailBytes",
    "WaLinkPreviewThumbnailFields",
    "WaLinkPreviewThumbnailInput",
    "WaLinkPreviewThumbnailStream",
    "WaLinkPreviewType",
    "build_extended_text_with_preview",
    "create_default_link_preview_fetcher",
    "find_first_link",
]
