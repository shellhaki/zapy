"""Port of ``src/media/sticker/__tests__/sticker-pack.test.ts``."""

from __future__ import annotations

import pytest

from zapy._media import StickerPackZipEntry, create_sticker_pack_zip_stream

_ZIP_LOCAL_FILE = 0x04034B50
_ZIP_CENTRAL_DIR = 0x02014B50
_ZIP_EOCD = 0x06054B50


def _read_u32le(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "little")


def _read_u16le(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 2], "little")


def _find_eocd(archive: bytes) -> int:
    for index in range(len(archive) - 22, -1, -1):
        if _read_u32le(archive, index) == _ZIP_EOCD:
            return index
    raise AssertionError("EOCD not found")


def _parse_zip(archive: bytes) -> list[tuple[str, bytes]]:
    eocd = _find_eocd(archive)
    entry_count = _read_u16le(archive, eocd + 10)
    central_size = _read_u32le(archive, eocd + 12)
    central_offset = _read_u32le(archive, eocd + 16)
    assert central_offset + central_size == eocd, "central dir abuts EOCD"

    entries: list[tuple[str, bytes]] = []
    cursor = central_offset
    for _ in range(entry_count):
        assert _read_u32le(archive, cursor) == _ZIP_CENTRAL_DIR
        compressed_size = _read_u32le(archive, cursor + 20)
        name_len = _read_u16le(archive, cursor + 28)
        extra_len = _read_u16le(archive, cursor + 30)
        comment_len = _read_u16le(archive, cursor + 32)
        local_offset = _read_u32le(archive, cursor + 42)
        file_name = archive[cursor + 46 : cursor + 46 + name_len].decode("utf-8")

        assert _read_u32le(archive, local_offset) == _ZIP_LOCAL_FILE
        local_name_len = _read_u16le(archive, local_offset + 26)
        local_extra_len = _read_u16le(archive, local_offset + 28)
        data_start = local_offset + 30 + local_name_len + local_extra_len
        entries.append((file_name, archive[data_start : data_start + compressed_size]))
        cursor += 46 + name_len + extra_len + comment_len
    return entries


def _drain(entries: list[StickerPackZipEntry]) -> bytes:
    return b"".join(create_sticker_pack_zip_stream(entries))


def test_zip_round_trips_entries_with_valid_eocd() -> None:
    stickers = [
        StickerPackZipEntry(
            file_name="sticker0.webp", source=bytes([0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3])
        ),
        StickerPackZipEntry(
            file_name="sticker1.webp",
            source=bytes([0x52, 0x49, 0x46, 0x46, 9, 8, 7, 6]),
        ),
    ]
    parsed = _parse_zip(_drain(stickers))
    assert len(parsed) == len(stickers)
    for index, sticker in enumerate(stickers):
        assert parsed[index][0] == sticker.file_name
        assert isinstance(sticker.source, bytes)
        assert parsed[index][1] == sticker.source


def test_zip_rejects_empty_duplicate_and_empty_names() -> None:
    with pytest.raises(ValueError, match="at least one entry"):
        create_sticker_pack_zip_stream([])
    with pytest.raises(ValueError, match="duplicate fileName"):
        create_sticker_pack_zip_stream(
            [
                StickerPackZipEntry(file_name="a.webp", source=bytes([1])),
                StickerPackZipEntry(file_name="a.webp", source=bytes([2])),
            ]
        )
    with pytest.raises(ValueError, match="non-empty fileName"):
        create_sticker_pack_zip_stream(
            [StickerPackZipEntry(file_name="", source=bytes([1]))]
        )


def test_zip_stores_entries_uncompressed_verbatim() -> None:
    original = bytes((index * 7) & 0xFF for index in range(2048))
    parsed = _parse_zip(_drain([StickerPackZipEntry("big.webp", original)]))
    assert len(parsed) == 1
    assert parsed[0][1] == original
