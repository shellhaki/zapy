"""3-byte big-endian length-prefixed frame codec.

Reassembles frames split across wire chunks and multiple frames merged into
one chunk. The intro frame (protocol header) is prepended once, on the first
encode. Raises on frames larger than ``max_frame_length``.
"""

from __future__ import annotations

_MAX_FRAME_LENGTH = (1 << 24) - 1


def _frame_length(header: bytes | bytearray) -> int:
    return (header[0] << 16) | (header[1] << 8) | header[2]


class WaFrameCodec:
    """Length-prefixed frame encoder/decoder with reassembly state."""

    def __init__(
        self,
        intro_frame: bytes | bytearray | None = None,
        max_frame_length: int = _MAX_FRAME_LENGTH,
    ) -> None:
        if (
            isinstance(max_frame_length, bool)
            or not isinstance(max_frame_length, int)
            or max_frame_length <= 0
        ):
            raise ValueError("maxFrameLength must be a positive safe integer")
        if max_frame_length >= 1 << 24:
            raise ValueError(
                "maxFrameLength must be lower than protocol limit (16777216)"
            )
        intro = bytes(intro_frame) if intro_frame is not None else b""
        self._intro_frame = intro if intro else None
        self._max_frame_length = max_frame_length
        self._intro_sent = False
        self._buffered = bytearray()

    def _assert_frame_length(self, length: int) -> None:
        if length > self._max_frame_length:
            raise ValueError(
                f"incoming frame is too large: {length} bytes "
                f"(max allowed: {self._max_frame_length})"
            )

    def _append_buffered(self, chunk: bytes | bytearray) -> None:
        if chunk:
            self._buffered.extend(chunk)

    def encode_frame(self, frame: bytes | bytearray) -> bytes:
        """Encode one frame, prepending the intro frame on the first call."""
        raw = bytes(frame)
        if len(raw) > self._max_frame_length:
            raise ValueError(
                f"frame is too large: {len(raw)} bytes "
                f"(max allowed: {self._max_frame_length})"
            )
        header = bytes(
            [(len(raw) >> 16) & 0xFF, (len(raw) >> 8) & 0xFF, len(raw) & 0xFF]
        )
        if not self._intro_sent and self._intro_frame is not None:
            self._intro_sent = True
            return self._intro_frame + header + raw
        self._intro_sent = True
        return header + raw

    def push_wire_chunk(self, chunk: bytes | bytearray) -> list[bytes]:
        """Feed wire bytes; returns every complete frame now available."""
        data = bytes(chunk)
        if not data:
            return []
        frames: list[bytes] = []
        offset = 0
        if self._buffered:
            buffered = bytes(self._buffered)
            if len(buffered) < 3:
                missing = 3 - len(buffered)
                if len(data) < missing:
                    self._append_buffered(data)
                    return frames
                self._append_buffered(data[:missing])
                buffered = bytes(self._buffered)
                length = _frame_length(buffered)
                self._assert_frame_length(length)
                rest = data[missing:]
                if len(rest) < length:
                    self._append_buffered(rest)
                    return frames
                frames.append(rest[:length])
                offset = missing + length
            else:
                length = _frame_length(buffered)
                self._assert_frame_length(length)
                payload_have = len(buffered) - 3
                missing = length - payload_have
                if missing > len(data):
                    self._append_buffered(data)
                    return frames
                if missing == 0:
                    frames.append(buffered[3 : 3 + length])
                elif payload_have == 0:
                    frames.append(data[:missing])
                else:
                    frames.append(buffered[3:] + data[:missing])
                offset = missing
            self._buffered = bytearray()
        rest = data[offset:]
        pos = 0
        while len(rest) - pos >= 3:
            length = _frame_length(rest[pos : pos + 3])
            self._assert_frame_length(length)
            if len(rest) - pos - 3 < length:
                break
            start = pos + 3
            frames.append(rest[start : start + length])
            pos = start + length
        self._buffered = bytearray(rest[pos:])
        return frames
