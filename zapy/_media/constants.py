"""Media CDN constants (mirrors ``src/media/constants.ts``)."""

from __future__ import annotations

from typing import Literal

DEFAULT_MEDIA_HOSTS: tuple[str, ...] = (
    "mmg.whatsapp.net",
    "mmg-fallback.whatsapp.net",
)

MEDIA_CONN_CACHE_GRACE_MS: int = 30_000

MEDIA_HKDF_SIZE: int = 80
IV_SIZE: int = 16
ENC_KEY_START: int = 16
ENC_KEY_END: int = 48
MAC_KEY_START: int = 48
MAC_KEY_END: int = 80
HMAC_TRUNCATED_SIZE: int = 10
SIDECAR_CHUNK_SIZE: int = 65_536
SIDECAR_HMAC_SIZE: int = 10

# Leading bytes buffered when deciding whether a payload supports progressive
# playback. The top-level boxes that settle it sit at the very front of the
# file, so this only has to survive a few small boxes before `moov`/`mdat`.
CONTAINER_SCAN_MAX_BYTES: int = 1_024

MediaUploadKind = Literal[
    "image",
    "video",
    "audio",
    "document",
    "sticker",
    "gif",
    "ptt",
    "ptv",
    "ads-image",
    "ads-video",
    "group-history",
    "md-app-state",
    "md-msg-hist",
    "music-artwork",
    "newsletter-music-artwork",
    "sticker-pack",
    "thumbnail-document",
    "thumbnail-image",
    "thumbnail-link",
    "thumbnail-sticker-pack",
    "thumbnail-video",
    "waffle-image",
    "waffle-video",
]

MEDIA_UPLOAD_PATHS: dict[str, str] = {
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

NewsletterMediaKind = Literal[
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
]

PpsUploadKind = Literal["photo", "biz-cover-photo"]

PPS_UPLOAD_PATHS: dict[str, str] = {
    "photo": "/pps/photo",
    "biz-cover-photo": "/pps/biz-cover-photo",
}

NEWSLETTER_MEDIA_UPLOAD_PATHS: dict[str, str] = {
    "image": "/newsletter/newsletter-image",
    "video": "/newsletter/newsletter-video",
    "audio": "/newsletter/newsletter-audio",
    "document": "/newsletter/newsletter-document",
    "sticker": "/newsletter/newsletter-sticker",
    "sticker-pack": "/newsletter/newsletter-sticker-pack",
    "gif": "/newsletter/newsletter-gif",
    "ptt": "/newsletter/newsletter-ptt",
    "ptv": "/newsletter/newsletter-ptv",
    "thumbnail-link": "/newsletter/newsletter-thumbnail-link",
}

__all__ = [
    "CONTAINER_SCAN_MAX_BYTES",
    "DEFAULT_MEDIA_HOSTS",
    "ENC_KEY_END",
    "ENC_KEY_START",
    "HMAC_TRUNCATED_SIZE",
    "IV_SIZE",
    "MAC_KEY_END",
    "MAC_KEY_START",
    "MEDIA_CONN_CACHE_GRACE_MS",
    "MEDIA_HKDF_SIZE",
    "MEDIA_UPLOAD_PATHS",
    "NEWSLETTER_MEDIA_UPLOAD_PATHS",
    "PPS_UPLOAD_PATHS",
    "SIDECAR_CHUNK_SIZE",
    "SIDECAR_HMAC_SIZE",
    "MediaUploadKind",
    "NewsletterMediaKind",
    "PpsUploadKind",
]
