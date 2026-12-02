"""Port of ``src/transport/noise/__tests__/frame-codec.test.ts``."""

from __future__ import annotations

import pytest

from zapy._transport.noise.frame_codec import WaFrameCodec


def _frame(length: int, seed: int) -> bytes:
    return bytes((seed * 31 + i * 7 + 3) & 0xFF for i in range(length))


def test_frame_codec_reassembles_identically_across_chunking_patterns() -> None:
    frames = [
        _frame(1, 1),
        _frame(3, 2),
        _frame(10, 3),
        _frame(100, 4),
        _frame(4095, 5),
        _frame(4096, 6),
        _frame(5000, 7),
        _frame(100_000, 8),
    ]
    encoder = WaFrameCodec()
    wire = b"".join(encoder.encode_frame(frame) for frame in frames)

    for chunk_size in (1, 2, 3, 5, 7, 13, 64, 4096, 8192, len(wire)):
        codec = WaFrameCodec()
        received: list[bytes] = []
        for _ in range(2):
            for offset in range(0, len(wire), chunk_size):
                for out in codec.push_wire_chunk(wire[offset : offset + chunk_size]):
                    received.append(bytes(out))
        assert len(received) == len(frames) * 2, f"chunk_size={chunk_size}"
        for i, frame in enumerate(received):
            expected = frames[i % len(frames)]
            assert frame == expected, f"chunk_size={chunk_size} frame={i}"


def test_frame_codec_rejects_oversize_frames() -> None:
    codec = WaFrameCodec(None, 10)

    read_codec = WaFrameCodec(None, 10)
    intro_codec = WaFrameCodec(bytes([1, 2]), 10)
    intro_wire = intro_codec.encode_frame(bytes([9, 8, 7]))
    assert intro_wire[:2] == bytes([1, 2])
    decoded = read_codec.push_wire_chunk(intro_wire[2:])
    assert decoded == [bytes([9, 8, 7])]

    with pytest.raises(ValueError, match="too large"):
        codec.encode_frame(bytes(11))
    with pytest.raises(ValueError, match="lower than protocol limit"):
        WaFrameCodec(None, 1 << 24)
    with pytest.raises(ValueError, match="too large"):
        read_codec.push_wire_chunk(bytes([0, 0, 11]) + bytes(11))
