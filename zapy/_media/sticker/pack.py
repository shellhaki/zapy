"""Uncompressed sticker-pack ZIP builder (mirrors ``src/media/sticker/``).

The archive is stored (no compression) so entry bytes survive verbatim;
WhatsApp encrypts the bundle itself at upload time.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass

_SIGNATURE_LOCAL_FILE: int = 0x04034B50
_SIGNATURE_CENTRAL_DIR: int = 0x02014B50
_SIGNATURE_END_OF_CENTRAL_DIR: int = 0x06054B50
_COMPRESSION_STORED: int = 0
_VERSION_NEEDED: int = 20
_LOCAL_HEADER_SIZE: int = 30
_CENTRAL_HEADER_SIZE: int = 46
_EOCD_SIZE: int = 22


def _build_crc32_table() -> tuple[int, ...]:
    table = [0] * 256
    for i in range(256):
        value = i
        for _ in range(8):
            value = 0xEDB88320 ^ (value >> 1) if value & 1 else value >> 1
        table[i] = value & 0xFFFFFFFF
    return tuple(table)


_CRC32_TABLE: tuple[int, ...] = _build_crc32_table()


def _crc32(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for byte in data:
        crc = _CRC32_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF


@dataclass(frozen=True, slots=True)
class StickerPackZipEntry:
    """One file of a sticker-pack zip: name plus raw bytes or a path."""

    file_name: str = ""
    source: bytes | str = b""


def _validate_entries(entries: list[StickerPackZipEntry]) -> None:
    if len(entries) == 0:
        raise ValueError("sticker pack zip requires at least one entry")
    seen: set[str] = set()
    for entry in entries:
        if not entry.file_name:
            raise ValueError("sticker pack zip entry requires a non-empty fileName")
        if entry.file_name in seen:
            raise ValueError(
                f"sticker pack zip has duplicate fileName: {entry.file_name}"
            )
        seen.add(entry.file_name)


def _load_entry_bytes(source: bytes | str) -> bytes:
    if isinstance(source, str):
        with open(source, "rb") as handle:
            return handle.read()
    return bytes(source)


def _build_local_header(name: bytes, crc: int, data_length: int) -> bytes:
    out = bytearray(_LOCAL_HEADER_SIZE + len(name))
    struct.pack_into(
        "<IHHHHHIIIHH",
        out,
        0,
        _SIGNATURE_LOCAL_FILE,
        _VERSION_NEEDED,
        0,
        _COMPRESSION_STORED,
        0,
        0,
        crc,
        data_length,
        data_length,
        len(name),
        0,
    )
    out[_LOCAL_HEADER_SIZE:] = name
    return bytes(out)


@dataclass(frozen=True, slots=True)
class _CentralEntry:
    name: bytes
    crc: int
    data_length: int
    local_offset: int


def _build_central_directory(entries: list[_CentralEntry]) -> bytes:
    total = sum(_CENTRAL_HEADER_SIZE + len(entry.name) for entry in entries)
    out = bytearray(total)
    offset = 0
    for entry in entries:
        struct.pack_into(
            "<IHHHHHHIIIHHHHHII",
            out,
            offset,
            _SIGNATURE_CENTRAL_DIR,
            _VERSION_NEEDED,
            _VERSION_NEEDED,
            0,
            _COMPRESSION_STORED,
            0,
            0,
            entry.crc,
            entry.data_length,
            entry.data_length,
            len(entry.name),
            0,
            0,
            0,
            0,
            0,
            entry.local_offset,
        )
        offset += _CENTRAL_HEADER_SIZE
        out[offset : offset + len(entry.name)] = entry.name
        offset += len(entry.name)
    return bytes(out)


def _build_eocd(
    entry_count: int, central_dir_size: int, central_dir_offset: int
) -> bytes:
    out = bytearray(_EOCD_SIZE)
    struct.pack_into(
        "<IHHHHIIH",
        out,
        0,
        _SIGNATURE_END_OF_CENTRAL_DIR,
        0,
        0,
        entry_count,
        entry_count,
        central_dir_size,
        central_dir_offset,
        0,
    )
    return bytes(out)


def create_sticker_pack_zip_stream(
    entries: list[StickerPackZipEntry],
) -> Iterator[bytes]:
    """Yield the stored ZIP chunks for ``entries`` (headers + raw data).

    Validates eagerly (like the oracle) and returns a chunk iterator so a
    failing entry list raises before any upload starts.
    """
    snapshot = list(entries)
    _validate_entries(snapshot)

    chunks: list[bytes] = []
    central: list[_CentralEntry] = []
    offset = 0
    for entry in snapshot:
        data = _load_entry_bytes(entry.source)
        name = entry.file_name.encode("utf-8")
        crc = _crc32(data)
        header = _build_local_header(name, crc, len(data))
        chunks.append(header)
        chunks.append(data)
        central.append(
            _CentralEntry(
                name=name, crc=crc, data_length=len(data), local_offset=offset
            )
        )
        offset += len(header) + len(data)
    central_dir = _build_central_directory(central)
    chunks.append(central_dir)
    chunks.append(_build_eocd(len(central), len(central_dir), offset))
    return iter(chunks)


__all__ = ["StickerPackZipEntry", "create_sticker_pack_zip_stream"]
