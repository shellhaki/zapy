"""In-memory pre-key store backend (mirrors ``src/store/memory/pre-key.store.ts``)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from zapy._signal.types import PreKeyRecord
from zapy._util.coercion import resolve_positive
from zapy._util.collections import set_bounded_map_entry

_DEFAULT_MAX_PRE_KEYS = 4096


class WaPreKeyMemoryStore:
    """In-memory one-time pre-keys with upload tracking and a size bound."""

    def __init__(self, max_pre_keys: int | None = None) -> None:
        self._pre_keys: dict[int, PreKeyRecord] = {}
        self._uploaded_pre_keys: set[int] = set()
        self._server_has_pre_keys = False
        self._next_pre_key_id = 1
        self._max_pre_keys = resolve_positive(
            max_pre_keys, _DEFAULT_MAX_PRE_KEYS, "WaPreKeyMemoryStoreOptions.maxPreKeys"
        )

    async def put_pre_key(self, record: PreKeyRecord) -> None:
        set_bounded_map_entry(
            self._pre_keys,
            record.key_id,
            record,
            self._max_pre_keys,
            lambda key_id, _record: self._uploaded_pre_keys.discard(key_id),
        )

    async def get_or_gen_pre_keys(
        self,
        count: int | float,
        generator: Callable[[int], PreKeyRecord | Awaitable[PreKeyRecord]],
    ) -> list[PreKeyRecord]:
        if (
            isinstance(count, bool)
            or not isinstance(count, (int, float))
            or int(count) != count
            or abs(count) > 2**53 - 1
            or count <= 0
        ):
            raise ValueError(f"invalid prekey count: {count}")
        count = int(count)
        available: list[PreKeyRecord] = []
        for key_id in sorted(self._pre_keys):
            if key_id not in self._uploaded_pre_keys:
                record = self._pre_keys.get(key_id)
                if record is None:
                    continue
                available.append(record)
                if len(available) >= count:
                    return available
        while len(available) < count:
            generated = generator(self._next_pre_key_id)
            self._next_pre_key_id += 1
            record = await generated if isinstance(generated, Awaitable) else generated
            set_bounded_map_entry(
                self._pre_keys,
                record.key_id,
                record,
                self._max_pre_keys,
                lambda key_id, _record: self._uploaded_pre_keys.discard(key_id),
            )
            available.append(record)
        return available

    async def get_pre_key_by_id(self, key_id: int) -> PreKeyRecord | None:
        return self._pre_keys.get(key_id)

    async def get_pre_keys_by_id(self, key_ids: list[int]) -> list[PreKeyRecord | None]:
        return [self._pre_keys.get(key_id) for key_id in key_ids]

    async def consume_pre_key_by_id(self, key_id: int) -> PreKeyRecord | None:
        record = self._pre_keys.get(key_id)
        if record is None:
            return None
        del self._pre_keys[key_id]
        self._uploaded_pre_keys.discard(key_id)
        return record

    async def get_or_gen_single_pre_key(
        self, generator: Callable[[int], PreKeyRecord | Awaitable[PreKeyRecord]]
    ) -> PreKeyRecord:
        records = await self.get_or_gen_pre_keys(1, generator)
        return records[0]

    async def mark_key_as_uploaded(self, key_id: int) -> None:
        if key_id < 0 or key_id >= self._next_pre_key_id:
            raise ValueError(f"prekey {key_id} is out of boundary")
        for candidate in self._pre_keys:
            if candidate <= key_id:
                self._uploaded_pre_keys.add(candidate)

    async def set_server_has_pre_keys(self, value: bool) -> None:
        self._server_has_pre_keys = value

    async def get_server_has_pre_keys(self) -> bool:
        return self._server_has_pre_keys

    async def clear(self) -> None:
        self._pre_keys.clear()
        self._uploaded_pre_keys.clear()
        self._server_has_pre_keys = False
        self._next_pre_key_id = 1
