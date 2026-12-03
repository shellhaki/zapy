"""Port of ``src/media/__tests__/container.test.ts`` (plus the two crypto
sidecar tests that live in that file).
"""

from __future__ import annotations

from collections.abc import AsyncIterator

from zapy._media import WaMediaCrypto, WaStreamableScanner, scan_streamable


async def _two_chunks(payload: bytes) -> AsyncIterator[bytes]:
    yield payload[:16]
    yield payload[16:]


_TEXT = "OggS\x00\x02\x00\x00rest-of-the-page".encode("latin-1")


def _box(box_type: str, payload_length: int, payload: bytes = b"") -> bytes:
    size = 8 + payload_length
    out = bytearray(size)
    out[0:4] = size.to_bytes(4, "big")
    out[4:8] = box_type.encode("ascii")
    if payload:
        out[8 : 8 + payload_length] = payload[:payload_length]
    return bytes(out)


def _concat(*parts: bytes) -> bytes:
    return b"".join(parts)


_FTYP = _box("ftyp", 24)
_MOOV = _box("moov", 120)
_MDAT = _box("mdat", 4096)
_FREE = _box("free", 0)


def test_scan_streamable_accepts_mp4_with_moov_first() -> None:
    assert scan_streamable(_concat(_FTYP, _MOOV, _MDAT)) is True
    assert scan_streamable(_concat(_FTYP, _FREE, _MOOV, _MDAT)) is True


def test_scan_streamable_rejects_mp4_with_mdat_first() -> None:
    assert scan_streamable(_concat(_FTYP, _MDAT, _MOOV)) is False
    assert scan_streamable(_concat(_FTYP, _FREE, _MDAT, _MOOV)) is False


def test_scan_streamable_leaves_non_iso_bmff_streamable() -> None:
    assert scan_streamable(_TEXT) is True
    assert scan_streamable(bytes(64)) is True


def test_scan_streamable_asks_for_more_bytes_when_head_too_short() -> None:
    assert scan_streamable(bytes(4)) is None
    assert scan_streamable(_concat(_FTYP)[:20]) is None


def test_scan_streamable_settles_past_scan_budget() -> None:
    assert scan_streamable(_concat(_FTYP, _box("free", 8192), _MDAT, _MOOV)) is True


def test_scanner_settles_across_chunk_boundaries() -> None:
    payload = _concat(_FTYP, _MDAT, _MOOV)
    scanner = WaStreamableScanner()
    scanner.push(payload[:3])
    assert scanner.verdict is None
    scanner.push(payload[3:40])
    assert scanner.verdict is False
    assert scanner.finish() is False


def test_scanner_defaults_to_streamable_when_payload_ends_early() -> None:
    scanner = WaStreamableScanner()
    scanner.push(bytes(2))
    assert scanner.verdict is None
    assert scanner.finish() is True


def test_encrypt_bytes_drops_sidecar_for_trailing_moov() -> None:
    media_key = bytes([7] * 32)
    streamable = WaMediaCrypto.encrypt_bytes(
        "video", media_key, _concat(_FTYP, _MOOV, _MDAT)
    )
    assert streamable.streaming_sidecar is not None
    assert len(streamable.streaming_sidecar) > 0

    not_streamable = WaMediaCrypto.encrypt_bytes(
        "video", media_key, _concat(_FTYP, _MDAT, _MOOV)
    )
    assert not_streamable.streaming_sidecar is None


async def test_encrypt_readable_drops_sidecar_for_trailing_moov() -> None:
    media_key = bytes([9] * 32)

    async def _encrypt_once(payload: bytes) -> bytes | None:
        result = await WaMediaCrypto.encrypt_readable(
            "video", media_key, _two_chunks(payload), sidecar=True
        )
        body = b"".join([chunk async for chunk in result.encrypted])
        metadata = await result.metadata
        assert len(body) > 0
        return metadata.streaming_sidecar

    assert await _encrypt_once(_concat(_FTYP, _MOOV, _MDAT)) is not None
    assert await _encrypt_once(_concat(_FTYP, _MDAT, _MOOV)) is None
