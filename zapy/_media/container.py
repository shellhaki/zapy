"""Progressive-playback detection (mirrors ``src/media/container.ts``).

An ISO-BMFF file (mp4/mov/3gp/m4a) is streamable only when its ``moov``
index box precedes the ``mdat`` payload box. With ``mdat`` first, a player
has to reach the end of the download before it can start decoding, so
advertising the file as seekable (by attaching a streaming sidecar) makes
the recipient fail to open it instead of falling back to a plain download.

Anything that is not ISO-BMFF - Ogg/Opus voice notes, for instance - is
reported as streamable: those containers carry their index inline and have
no equivalent failure mode.
"""

from __future__ import annotations

from zapy._media.constants import CONTAINER_SCAN_MAX_BYTES

WaStreamableVerdict = bool | None

_BOX_HEADER_SIZE: int = 8
_LARGE_BOX_HEADER_SIZE: int = 16
_LARGE_BOX_SIZE_MARKER: int = 1
_BOX_TYPE_FTYP: int = 0x66747970
_BOX_TYPE_MOOV: int = 0x6D6F6F76
_BOX_TYPE_MDAT: int = 0x6D646174


def _read_u32(data: bytes | bytearray, offset: int) -> int:
    return (
        (data[offset] << 24)
        | (data[offset + 1] << 16)
        | (data[offset + 2] << 8)
        | data[offset + 3]
    ) & 0xFFFFFFFF


def scan_streamable(head: bytes | bytearray) -> WaStreamableVerdict:
    """Decide progressive playback from the leading payload bytes.

    Returns ``True`` when streamable, ``False`` when not, ``None`` when
    ``head`` is too short to tell and the caller should retry with more.
    """
    if len(head) < _BOX_HEADER_SIZE:
        return None
    if _read_u32(head, 4) != _BOX_TYPE_FTYP:
        return True

    offset = 0
    while offset + _BOX_HEADER_SIZE <= len(head):
        box_type = _read_u32(head, offset + 4)
        if box_type == _BOX_TYPE_MOOV:
            return True
        if box_type == _BOX_TYPE_MDAT:
            return False

        size = _read_u32(head, offset)
        header_size = _BOX_HEADER_SIZE
        if size == _LARGE_BOX_SIZE_MARKER:
            if offset + _LARGE_BOX_HEADER_SIZE > len(head):
                return None
            if _read_u32(head, offset + _BOX_HEADER_SIZE) != 0:
                return True
            size = _read_u32(head, offset + _BOX_HEADER_SIZE + 4)
            header_size = _LARGE_BOX_HEADER_SIZE
        elif size == 0:
            return True
        if size < header_size:
            return True
        offset += size
        if offset > CONTAINER_SCAN_MAX_BYTES:
            return True
    return True if offset > CONTAINER_SCAN_MAX_BYTES else None


class WaStreamableScanner:
    """Incremental front-end for :func:`scan_streamable`.

    Buffers at most ``CONTAINER_SCAN_MAX_BYTES`` leading bytes and settles
    on ``True`` once that budget is spent without a verdict.
    """

    def __init__(self) -> None:
        self._head = bytearray(CONTAINER_SCAN_MAX_BYTES)
        self._head_length = 0
        self._settled: WaStreamableVerdict = None

    @property
    def verdict(self) -> WaStreamableVerdict:
        """Verdict so far; ``None`` until enough bytes have been seen."""
        return self._settled

    def push(self, chunk: bytes | bytearray) -> None:
        """Feed the next payload chunk; ignored once the verdict settled."""
        if self._settled is not None or len(chunk) == 0:
            return
        room = len(self._head) - self._head_length
        if room > 0:
            copied = min(room, len(chunk))
            self._head[self._head_length : self._head_length + copied] = chunk[:copied]
            self._head_length += copied
        self._settled = scan_streamable(bytes(self._head[: self._head_length]))
        if self._settled is None and self._head_length == len(self._head):
            self._settled = True

    def finish(self) -> bool:
        """Verdict to use once the payload has ended, defaulting to streamable."""
        return self._settled if self._settled is not None else True


__all__ = ["WaStreamableScanner", "WaStreamableVerdict", "scan_streamable"]
