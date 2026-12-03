"""App-state collection/key helpers (mirrors ``src/appstate/utils.ts``).

The media-transfer client is expressed as a structural
:class:`AppStateMediaTransferClient` protocol: the media layer is not ported
yet, so callers inject any object with the same ``download_and_decrypt``
shape (mirroring the injected downloader precedent of the link-preview
port).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any, Protocol

from zapy._appstate.constants import WA_APP_STATE_COLLECTIONS, WA_APP_STATE_KEY_TYPES
from zapy._appstate.types import AppStateCollectionName, WaAppStateSyncKey
from zapy._util.bytes import decode_proto_bytes

_APP_STATE_COLLECTION_NAMES = frozenset(WA_APP_STATE_COLLECTIONS.values())


class AppStateMediaTransferClient(Protocol):
    """Structural media downloader used for external app-state blobs."""

    async def download_and_decrypt(
        self,
        *,
        direct_path: str,
        media_type: str,
        media_key: bytes,
        file_sha256: bytes,
        file_enc_sha256: bytes,
    ) -> bytes: ...


def parse_collection_name(value: str | None) -> AppStateCollectionName | None:
    """Return ``value`` as a known collection name, or ``None`` when unknown."""
    return value if value in _APP_STATE_COLLECTION_NAMES else None


def key_epoch(key_id: bytes | bytearray) -> int:
    """Read the 32-bit big-endian epoch in bytes 2..5; ``-1`` when too short."""
    if len(key_id) < 6:
        return -1
    return key_id[2] * 16_777_216 + key_id[3] * 65_536 + key_id[4] * 256 + key_id[5]


def _key_device_id(key_id: bytes | bytearray) -> int | None:
    if len(key_id) < 6:
        return None
    return (key_id[0] << 8) | key_id[1]


def pick_active_sync_key(
    keys: Iterable[WaAppStateSyncKey],
) -> WaAppStateSyncKey | None:
    """Pick the highest-epoch sync key, ties broken by lower device id."""
    active: WaAppStateSyncKey | None = None
    for key in keys:
        if active is None:
            active = key
            continue
        current_epoch = key_epoch(active.key_id)
        next_epoch = key_epoch(key.key_id)
        if next_epoch > current_epoch:
            active = key
            continue
        if next_epoch < current_epoch:
            continue
        next_device_id = _key_device_id(key.key_id)
        current_device_id = _key_device_id(active.key_id)
        if (
            next_device_id is not None
            and current_device_id is not None
            and next_device_id < current_device_id
        ):
            active = key
    return active


async def download_external_blob_reference(
    media_transfer: AppStateMediaTransferClient,
    reference: Any,
) -> bytes:
    """Download and decrypt an external app-state blob via ``media_transfer``."""
    direct_path = reference.directPath
    if not direct_path:
        raise ValueError("external blob reference is missing directPath")
    media_key = decode_proto_bytes(reference.mediaKey, "external blob mediaKey")
    file_sha256 = decode_proto_bytes(reference.fileSha256, "external blob fileSha256")
    file_enc_sha256 = decode_proto_bytes(
        reference.fileEncSha256, "external blob fileEncSha256"
    )
    return await media_transfer.download_and_decrypt(
        direct_path=direct_path,
        media_type=WA_APP_STATE_KEY_TYPES["MD_APP_STATE"],
        media_key=media_key,
        file_sha256=file_sha256,
        file_enc_sha256=file_enc_sha256,
    )
