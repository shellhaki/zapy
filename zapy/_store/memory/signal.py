"""In-memory signal store backend (mirrors ``src/store/memory/signal.store.ts``)."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from zapy._signal.types import RegistrationInfo, SignedPreKeyRecord


class WaSignalMemoryStore:
    """In-memory registration info + signed pre-key."""

    def __init__(self) -> None:
        self._registration_info: RegistrationInfo | None = None
        self._signed_pre_key: SignedPreKeyRecord | None = None
        self._signed_pre_key_rotation_ts: int | None = None

    async def get_registration_info(self) -> RegistrationInfo | None:
        return self._registration_info

    async def set_registration_info(self, info: RegistrationInfo) -> None:
        self._registration_info = info

    async def get_signed_pre_key(self) -> SignedPreKeyRecord | None:
        return self._signed_pre_key

    async def set_signed_pre_key(self, record: SignedPreKeyRecord) -> None:
        self._signed_pre_key = record

    async def get_signed_pre_key_by_id(self, key_id: int) -> SignedPreKeyRecord | None:
        if self._signed_pre_key is None:
            return None
        return self._signed_pre_key if self._signed_pre_key.key_id == key_id else None

    async def set_signed_pre_key_rotation_ts(self, value: int | None) -> None:
        self._signed_pre_key_rotation_ts = value

    async def get_signed_pre_key_rotation_ts(self) -> int | None:
        return self._signed_pre_key_rotation_ts

    async def clear(self) -> None:
        self._registration_info = None
        self._signed_pre_key = None
        self._signed_pre_key_rotation_ts = None
