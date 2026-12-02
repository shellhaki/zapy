"""Port of ``src/message/addons/link-preview/__tests__/builder.test.ts``."""

from __future__ import annotations

from zapy._message.addons.link_preview.builder import (
    WaLinkPreviewThumbnailFields,
    build_extended_text_with_preview,
)
from zapy._message.addons.link_preview.types import (
    PREVIEW_TYPE_NONE,
    PREVIEW_TYPE_VIDEO,
    WaLinkPreviewResolved,
)


def test_builder_sets_matched_text_title_description_preview_type() -> None:
    message = build_extended_text_with_preview(
        "check https://example.com",
        WaLinkPreviewResolved(
            matched_text="https://example.com",
            title="Example",
            description="An example site",
            preview_type=PREVIEW_TYPE_NONE,
        ),
        WaLinkPreviewThumbnailFields(),
    )
    extended = message.extendedTextMessage
    assert extended.text == "check https://example.com"
    assert extended.matchedText == "https://example.com"
    assert extended.title == "Example"
    assert extended.description == "An example site"
    assert extended.previewType == PREVIEW_TYPE_NONE


def test_builder_inlines_jpeg_thumbnail_bytes() -> None:
    thumb = bytes([1, 2, 3])
    message = build_extended_text_with_preview(
        "x https://example.com",
        WaLinkPreviewResolved(
            matched_text="https://example.com",
            preview_type=PREVIEW_TYPE_NONE,
        ),
        WaLinkPreviewThumbnailFields(jpeg_thumbnail=thumb),
    )
    extended = message.extendedTextMessage
    assert bytes(extended.jpegThumbnail) == thumb
    assert not extended.HasField("thumbnailDirectPath")


def test_builder_maps_hq_thumbnail_fields_and_video_preview_type() -> None:
    sha = bytes([7] * 32)
    enc_sha = bytes([8] * 32)
    media_key = bytes([9] * 32)
    message = build_extended_text_with_preview(
        "x https://example.com",
        WaLinkPreviewResolved(
            matched_text="https://example.com",
            preview_type=PREVIEW_TYPE_VIDEO,
        ),
        WaLinkPreviewThumbnailFields(
            thumbnail_direct_path="/v/x",
            thumbnail_sha256=sha,
            thumbnail_enc_sha256=enc_sha,
            media_key=media_key,
            media_key_timestamp=1234,
            thumbnail_width=100,
            thumbnail_height=200,
        ),
    )
    extended = message.extendedTextMessage
    assert extended.thumbnailDirectPath == "/v/x"
    assert bytes(extended.thumbnailSha256) == sha
    assert bytes(extended.thumbnailEncSha256) == enc_sha
    assert bytes(extended.mediaKey) == media_key
    assert extended.mediaKeyTimestamp == 1234
    assert extended.thumbnailWidth == 100
    assert extended.thumbnailHeight == 200
    assert extended.previewType == PREVIEW_TYPE_VIDEO


def test_builder_omits_unset_optional_fields() -> None:
    message = build_extended_text_with_preview(
        "x https://example.com",
        WaLinkPreviewResolved(
            matched_text="https://example.com",
            preview_type=PREVIEW_TYPE_NONE,
        ),
        WaLinkPreviewThumbnailFields(),
    )
    extended = message.extendedTextMessage
    assert not extended.HasField("title")
    assert not extended.HasField("description")
    assert not extended.HasField("jpegThumbnail")
    assert not extended.HasField("thumbnailDirectPath")
    assert not extended.HasField("mediaKey")
