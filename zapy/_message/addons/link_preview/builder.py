"""Extended-text message assembly (mirrors ``link-preview/builder.ts``)."""

from __future__ import annotations

from dataclasses import dataclass

from zapy._message.addons.link_preview.types import WaLinkPreviewResolved
from zapy._proto import WAProto_pb2


@dataclass(frozen=True, slots=True)
class WaLinkPreviewThumbnailFields:
    """Uploaded-thumbnail fields merged into the extended-text message."""

    jpeg_thumbnail: bytes | None = None
    thumbnail_direct_path: str | None = None
    thumbnail_sha256: bytes | None = None
    thumbnail_enc_sha256: bytes | None = None
    media_key: bytes | None = None
    media_key_timestamp: int | None = None
    thumbnail_width: int | None = None
    thumbnail_height: int | None = None


def build_extended_text_with_preview(
    text: str,
    resolved: WaLinkPreviewResolved,
    thumbnail_fields: WaLinkPreviewThumbnailFields,
) -> WAProto_pb2.Message:
    """Build the ``Message`` carrying ``text`` plus the resolved preview."""
    extended = WAProto_pb2.Message.ExtendedTextMessage(
        text=text,
        matchedText=resolved.matched_text,
        previewType=resolved.preview_type,
    )
    if resolved.title is not None:
        extended.title = resolved.title
    if resolved.description is not None:
        extended.description = resolved.description
    if thumbnail_fields.jpeg_thumbnail is not None:
        extended.jpegThumbnail = thumbnail_fields.jpeg_thumbnail
    if thumbnail_fields.thumbnail_direct_path is not None:
        extended.thumbnailDirectPath = thumbnail_fields.thumbnail_direct_path
    if thumbnail_fields.thumbnail_sha256 is not None:
        extended.thumbnailSha256 = thumbnail_fields.thumbnail_sha256
    if thumbnail_fields.thumbnail_enc_sha256 is not None:
        extended.thumbnailEncSha256 = thumbnail_fields.thumbnail_enc_sha256
    if thumbnail_fields.media_key is not None:
        extended.mediaKey = thumbnail_fields.media_key
    if thumbnail_fields.media_key_timestamp is not None:
        extended.mediaKeyTimestamp = thumbnail_fields.media_key_timestamp
    if thumbnail_fields.thumbnail_width is not None:
        extended.thumbnailWidth = thumbnail_fields.thumbnail_width
    if thumbnail_fields.thumbnail_height is not None:
        extended.thumbnailHeight = thumbnail_fields.thumbnail_height
    return WAProto_pb2.Message(extendedTextMessage=extended)
