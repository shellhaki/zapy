"""Sticker-pack helpers (mirrors ``src/message/kinds/sticker-pack.ts``).

``StickerPackZipEntry`` mirrors ``src/media/sticker/sticker-pack.ts`` (media
layer, ``zapy._media``); the zip itself is built there when the media layer
lands.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from zapy._message.encode.content import MessageDict
from zapy._message.types import WaSendStickerPackMessage


@dataclass(frozen=True, slots=True)
class StickerPackZipEntry:
    """One file of a sticker-pack zip: name plus raw bytes or text."""

    file_name: str = ""
    source: bytes | str = b""


def validate_sticker_pack_input(content: WaSendStickerPackMessage) -> None:
    """Reject empty packs, nameless tray icons, and tray/sticker name collisions."""
    if len(content.stickers) == 0:
        raise ValueError("sticker pack requires at least one sticker")
    if content.tray_icon is None or not content.tray_icon.file_name:
        raise ValueError("sticker pack trayIcon requires a non-empty fileName")
    if any(
        sticker.file_name == content.tray_icon.file_name for sticker in content.stickers
    ):
        raise ValueError(
            "sticker pack trayIcon.fileName "
            f"{content.tray_icon.file_name} collides with a"
            " sticker fileName; the tray icon must be a separate ZIP entry"
        )


def to_sticker_pack_zip_entries(
    content: WaSendStickerPackMessage,
) -> list[StickerPackZipEntry]:
    """Order zip entries as stickers first, tray icon last."""
    if content.tray_icon is None:
        raise ValueError("sticker pack trayIcon requires a non-empty fileName")
    return [
        *[
            StickerPackZipEntry(file_name=sticker.file_name, source=sticker.media)
            for sticker in content.stickers
        ],
        StickerPackZipEntry(
            file_name=content.tray_icon.file_name, source=content.tray_icon.media
        ),
    ]


def to_sticker_pack_proto_stickers(
    content: WaSendStickerPackMessage,
) -> list[MessageDict]:
    """Map sticker inputs onto ``StickerPackMessage.Sticker`` dicts."""
    stickers: list[MessageDict] = []
    for sticker in content.stickers:
        entry: dict[str, Any] = {
            "fileName": sticker.file_name,
            "emojis": list(sticker.emojis),
            "isAnimated": bool(sticker.is_animated),
            "isLottie": bool(sticker.is_lottie),
            "mimetype": sticker.mimetype
            if sticker.mimetype is not None
            else "image/webp",
        }
        stickers.append(entry)
    return stickers
