"""Shared codec and per-domain implementations for the public stores.

The public backends (:class:`zapy.stores.MemoryStore`,
:class:`zapy.stores.SqliteStore`, :class:`zapy.stores.JsonFileStore`) all
expose the same per-domain attributes (``auth``, ``signal``, ``pre_key``,
``session``, ``identity``, ``sender_key``, ``app_state``, ``messages``,
``threads``, ``contacts``, ``privacy_token``, ``retry``, ``group_metadata``,
``chat_metadata``, ``device_list``, ``message_secret``). Each attribute
implements the matching :mod:`zapy._store.contracts` protocol, so any of
them can be handed to :class:`zapy._auth.auth_client.WaAuthClient`,
the coordinators, or :func:`zapy._store.create_store.create_store`
(via :func:`to_wa_backend`).

This module holds the pieces shared by the durable backends:

- :func:`encode_jsonable` / :func:`decode_jsonable`: a JSON-compatible
  codec for store values (bytes, tuples, sets, dataclasses and plain
  JSON scalars). Anything else raises :class:`TypeError`.
- :class:`RecordMap`: the async key/value seam one domain store talks to.
  ``sqlite.py`` and ``json_file.py`` each provide an implementation.
- One private per-domain store class per contract, written once against
  :class:`RecordMap` and reused by both durable backends. The logic
  mirrors the in-memory backends in :mod:`zapy._store.memory` (merge
  rules, TTL handling, ordering), only the persistence differs.

Example:
    >>> from zapy.stores.base import encode_jsonable, decode_jsonable
    >>> decode_jsonable(encode_jsonable({"key": b"\\x01\\x02"}))
    {'key': b'\\x01\\x02'}
"""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import importlib
import inspect
import math
import time
from collections.abc import Awaitable, Callable, Sequence
from typing import Any, Protocol

from zapy._protocol.defaults import HOST_DOMAIN
from zapy._store.contracts.appstate import (
    WaAppStateCollectionStateUpdate,
    WaAppStateCollectionStoreState,
    WaAppStateCollectionVersion,
    WaAppStateStore,
    WaAppStateStoreData,
    WaAppStateSyncKey,
)
from zapy._store.contracts.auth import WaAuthStore
from zapy._store.contracts.chat_metadata import (
    WaChatMetadataSnapshot,
    WaChatMetadataStore,
)
from zapy._store.contracts.contact import WaContactStore, WaStoredContactRecord
from zapy._store.contracts.device_list import (
    WaDeviceListSnapshot,
    WaDeviceListStore,
)
from zapy._store.contracts.group_metadata import (
    WaGroupMetadataSnapshot,
    WaGroupMetadataStore,
)
from zapy._store.contracts.identity import WaIdentityStore
from zapy._store.contracts.message import WaMessageStore, WaStoredMessageRecord
from zapy._store.contracts.message_secret import (
    WaMessageSecretEntry,
    WaMessageSecretEntryWithId,
    WaMessageSecretStore,
)
from zapy._store.contracts.pre_key import WaPreKeyStore
from zapy._store.contracts.privacy_token import (
    WaPrivacyTokenStore,
    WaStoredPrivacyTokenRecord,
)
from zapy._store.contracts.retry import WaRetryRequesterStatus, WaRetryStore
from zapy._store.contracts.sender_key import WaGroupSenderKeyList, WaSenderKeyStore
from zapy._store.contracts.session import WaSessionStore
from zapy._store.contracts.signal import WaSignalStore
from zapy._store.contracts.thread import WaStoredThreadRecord, WaThreadStore
from zapy._store.create_store import WaStoreBackend
from zapy._store.memory.session import signal_address_key
from zapy._util.collections import normalize_query_limit

__all__ = [
    "CACHE_BACKEND_DOMAINS",
    "STORE_BACKEND_DOMAINS",
    "RecordMap",
    "decode_jsonable",
    "encode_jsonable",
    "is_user_jid",
    "merge_contact_records",
    "merge_privacy_token_record",
    "pick_active_sync_key",
    "replace_record_field",
    "to_wa_backend",
    "utcnow_ms",
    "validate_ttl_ms",
]

#: Persistent domains keyed in :attr:`WaStoreBackend.stores`.
STORE_BACKEND_DOMAINS: tuple[str, ...] = (
    "auth",
    "signal",
    "pre_key",
    "session",
    "identity",
    "sender_key",
    "app_state",
    "messages",
    "threads",
    "contacts",
    "privacy_token",
)

#: Cache domains keyed in :attr:`WaStoreBackend.caches`.
CACHE_BACKEND_DOMAINS: tuple[str, ...] = (
    "retry",
    "group_metadata",
    "chat_metadata",
    "device_list",
    "message_secret",
)

APP_STATE_EMPTY_LT_HASH = bytes(128)
"""Empty app-state hash (mirrors the Layer 12 appstate constant)."""

_MARKER_BYTES = "$zapy.bytes"
_MARKER_TUPLE = "$zapy.tuple"
_MARKER_SET = "$zapy.set"
_MARKER_DATACLASS = "$zapy.dataclass"

_DEFAULT_RETRY_TTL_MS = 60 * 1000
_DEFAULT_GROUP_METADATA_TTL_MS = 5 * 60 * 1000
_DEFAULT_CHAT_METADATA_TTL_MS = 30 * 60 * 1000
_DEFAULT_DEVICE_LIST_TTL_MS = 5 * 60 * 1000
_DEFAULT_MESSAGE_SECRET_TTL_MS = 30 * 60 * 1000

_MAX_SAFE_INTEGER = 2**53 - 1


def utcnow_ms() -> int:
    """Return the current wall-clock time in integer milliseconds.

    Example:
        >>> isinstance(utcnow_ms(), int)
        True
    """
    return int(time.time() * 1000)


def validate_ttl_ms(value: int | float, name: str) -> float:
    """Validate a TTL in milliseconds, mirroring the memory backends.

    Example:
        >>> validate_ttl_ms(1000, "retry_ttl_ms")
        1000.0
    """
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"{name} must be a positive finite number")
    return float(value)


def encode_jsonable(value: Any) -> Any:
    """Encode ``value`` into JSON-native data (dicts, lists, strings...).

    Bytes become base64 ``{"$zapy.bytes": ...}`` markers, tuples/sets get
    their own markers, and dataclass instances are stored with their
    ``module:qualname`` plus encoded ``{"fields": ...}``. Plain dicts may
    only use string keys; anything else raises :class:`TypeError`.

    Example:
        >>> encode_jsonable((1, b"ab"))
        {'$zapy.tuple': [1, {'$zapy.bytes': 'YWI='}]}
    """
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non-finite floats are not serializable")
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {_MARKER_BYTES: base64.b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, (list, tuple)):
        items = [encode_jsonable(item) for item in value]
        if isinstance(value, list):
            return items
        return {_MARKER_TUPLE: items}
    if isinstance(value, (set, frozenset)):
        return {_MARKER_SET: [encode_jsonable(item) for item in value]}
    if isinstance(value, dict):
        encoded: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(
                    f"store dict keys must be str, got {type(key).__name__}"
                )
            encoded[key] = encode_jsonable(item)
        return encoded
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        cls = type(value)
        fields = {
            field.name: encode_jsonable(getattr(value, field.name))
            for field in dataclasses.fields(value)
            if field.init
        }
        return {
            _MARKER_DATACLASS: f"{cls.__module__}:{cls.__qualname__}",
            "fields": fields,
        }
    raise TypeError(f"store values of type {type(value).__name__} are not serializable")


def decode_jsonable(data: Any) -> Any:
    """Inverse of :func:`encode_jsonable`.

    Example:
        >>> decode_jsonable({'$zapy.bytes': 'YWI='})
        b'ab'
    """
    if data is None or isinstance(data, (bool, int, float, str)):
        return data
    if isinstance(data, list):
        return [decode_jsonable(item) for item in data]
    if isinstance(data, dict):
        if set(data.keys()) == {_MARKER_BYTES}:
            raw = data[_MARKER_BYTES]
            if not isinstance(raw, str):
                raise TypeError("corrupt $zapy.bytes payload")
            return base64.b64decode(raw.encode("ascii"))
        if set(data.keys()) == {_MARKER_TUPLE}:
            items = data[_MARKER_TUPLE]
            if not isinstance(items, list):
                raise TypeError("corrupt $zapy.tuple payload")
            return tuple(decode_jsonable(item) for item in items)
        if set(data.keys()) == {_MARKER_SET}:
            items = data[_MARKER_SET]
            if not isinstance(items, list):
                raise TypeError("corrupt $zapy.set payload")
            return set(decode_jsonable(item) for item in items)
        if set(data.keys()) == {_MARKER_DATACLASS, "fields"}:
            path = data[_MARKER_DATACLASS]
            fields = data["fields"]
            if not isinstance(path, str) or not isinstance(fields, dict):
                raise TypeError("corrupt $zapy.dataclass payload")
            cls = _import_type(path)
            kwargs = {key: decode_jsonable(item) for key, item in fields.items()}
            return cls(**kwargs)
        return {key: decode_jsonable(item) for key, item in data.items()}
    raise TypeError(f"unexpected store payload of type {type(data).__name__}")


def _import_type(path: str) -> Any:
    """Import ``module:qualname`` (used by :func:`decode_jsonable`)."""
    module_name, sep, qualname = path.partition(":")
    if not sep or not qualname:
        raise TypeError(f"corrupt dataclass reference: {path!r}")
    module = importlib.import_module(module_name)
    resolved: Any = module
    for part in qualname.split("."):
        resolved = getattr(resolved, part)
    return resolved


class RecordMap(Protocol):
    """Async key/value persistence for one store domain (live objects).

    The map stores decoded values; serialization is the implementation's
    job. Re-putting an existing key refreshes its position (insertion
    order follows last write, mirroring the memory backends).

    Example:
        >>> class DictMap:
        ...     def __init__(self) -> None:
        ...         self._items: dict[str, object] = {}
        ...     async def get(self, key: str) -> object | None:
        ...         return self._items.get(key)
        ...     async def put(self, key: str, value: object) -> None:
        ...         self._items.pop(key, None)
        ...         self._items[key] = value
        ...     async def remove(self, key: str) -> bool:
        ...         return self._items.pop(key, None) is not None
        ...     async def scan(self) -> dict[str, object]:
        ...         return dict(self._items)
        ...     async def reset(self) -> None:
        ...         self._items.clear()
    """

    async def get(self, key: str) -> Any | None:
        """Return the value for ``key``, or ``None`` when absent."""
        ...

    async def put(self, key: str, value: Any) -> None:
        """Insert or replace ``key``, refreshing its position."""
        ...

    async def remove(self, key: str) -> bool:
        """Delete ``key``; return whether something was removed."""
        ...

    async def scan(self) -> dict[str, Any]:
        """Return every entry in insertion (last-write) order."""
        ...

    async def reset(self) -> None:
        """Drop every entry."""
        ...


def replace_record_field(record: Any, name: str, value: Any) -> Any:
    """Return ``record`` with ``name`` replaced by ``value``.

    Frozen dataclasses use :func:`dataclasses.replace`; anything else is
    shallow-copied and assigned. Used for ``Any``-typed store records
    whose concrete shape is owned by a later layer.

    Example:
        >>> import dataclasses
        >>> @dataclasses.dataclass(frozen=True)
        ... class R:
        ...     a: int
        >>> replace_record_field(R(a=1), "a", 2)
        R(a=2)
    """
    import copy

    if dataclasses.is_dataclass(record) and not isinstance(record, type):
        return dataclasses.replace(record, **{name: value})
    duplicated = copy.copy(record)
    setattr(duplicated, name, value)
    return duplicated


def is_user_jid(jid: str) -> bool:
    """Mirror ``isUserJid``: true for ``<user>@s.whatsapp.net`` (single @).

    Example:
        >>> is_user_jid("123@s.whatsapp.net")
        True
    """
    server = HOST_DOMAIN
    at_index = len(jid) - len(server) - 1
    if at_index < 1 or jid[at_index] != "@" or not jid.endswith(server):
        return False
    for index in range(at_index):
        if jid[index] == "@":
            return False
    return True


def merge_contact_records(
    previous: WaStoredContactRecord | None, incoming: WaStoredContactRecord
) -> WaStoredContactRecord:
    """Merge ``incoming`` over ``previous`` (mirrors the memory backend).

    Example:
        >>> r = WaStoredContactRecord(jid="a", last_updated_ms=1)
        >>> merge_contact_records(None, r) == r
        True
    """
    if previous is None:
        return incoming
    return WaStoredContactRecord(
        jid=incoming.jid,
        display_name=(
            incoming.display_name
            if incoming.display_name is not None
            else previous.display_name
        ),
        push_name=(
            incoming.push_name if incoming.push_name is not None else previous.push_name
        ),
        lid=incoming.lid if incoming.lid is not None else previous.lid,
        phone_number=(
            incoming.phone_number
            if incoming.phone_number is not None
            else previous.phone_number
        ),
        username=(
            incoming.username if incoming.username is not None else previous.username
        ),
        last_updated_ms=max(previous.last_updated_ms, incoming.last_updated_ms),
    )


def merge_privacy_token_record(
    existing: WaStoredPrivacyTokenRecord, incoming: WaStoredPrivacyTokenRecord
) -> WaStoredPrivacyTokenRecord:
    """Merge ``incoming`` over ``existing`` (mirrors the memory backend).

    Example:
        >>> a = WaStoredPrivacyTokenRecord(jid="a", updated_at_ms=1)
        >>> b = WaStoredPrivacyTokenRecord(jid="a", updated_at_ms=2)
        >>> merge_privacy_token_record(a, b).updated_at_ms
        2
    """
    return WaStoredPrivacyTokenRecord(
        jid=incoming.jid,
        tc_token=(
            incoming.tc_token if incoming.tc_token is not None else existing.tc_token
        ),
        tc_token_timestamp=(
            incoming.tc_token_timestamp
            if incoming.tc_token_timestamp is not None
            else existing.tc_token_timestamp
        ),
        tc_token_sender_timestamp=(
            incoming.tc_token_sender_timestamp
            if incoming.tc_token_sender_timestamp is not None
            else existing.tc_token_sender_timestamp
        ),
        nct_salt=(
            incoming.nct_salt if incoming.nct_salt is not None else existing.nct_salt
        ),
        updated_at_ms=incoming.updated_at_ms,
    )


def pick_active_sync_key(keys: Sequence[Any]) -> Any | None:
    """Pick the active sync key: highest epoch, ties broken by device id.

    Mirrors the private helper in :mod:`zapy._store.memory.appstate`;
    operates on records exposing ``key_id: bytes``.

    Example:
        >>> pick_active_sync_key([]) is None
        True
    """
    active: Any | None = None
    for key in keys:
        if active is None:
            active = key
            continue
        if _sync_key_epoch(key.key_id) <= _sync_key_epoch(active.key_id):
            if _sync_key_epoch(key.key_id) != _sync_key_epoch(active.key_id):
                continue
            next_device = _sync_key_device_id(key.key_id)
            current_device = _sync_key_device_id(active.key_id)
            if (
                next_device is None
                or current_device is None
                or next_device >= current_device
            ):
                continue
        active = key
    return active


def _sync_key_device_id(key_id: bytes) -> int | None:
    return None if len(key_id) < 6 else (key_id[0] << 8) | key_id[1]


def _sync_key_epoch(key_id: bytes) -> int:
    if len(key_id) < 6:
        return -1
    return key_id[2] * 16_777_216 + key_id[3] * 65_536 + key_id[4] * 256 + key_id[5]


def _sync_key_hex(key_id: bytes) -> str:
    return bytes(key_id).hex()


def to_wa_backend(store: Any) -> WaStoreBackend:
    """Adapt a public store into a :class:`WaStoreBackend` for create_store.

    Every persistent domain factory returns the matching attribute of
    ``store`` (ignoring the session id: one public store backs one
    session, mirroring ``createStore({backends, providers})`` with every
    provider pointing at the same backend).

    Example:
        >>> from zapy.stores.memory import MemoryStore
        >>> backend = to_wa_backend(MemoryStore())
        >>> sorted(backend.stores.keys()) == sorted(STORE_BACKEND_DOMAINS)
        True
    """
    stores: dict[str, Callable[[str], Any]] = {}
    for domain in STORE_BACKEND_DOMAINS:
        stores[domain] = _domain_factory(store, domain)
    caches: dict[str, Callable[[str], Any]] = {}
    for domain in CACHE_BACKEND_DOMAINS:
        caches[domain] = _domain_factory(store, domain)
    return WaStoreBackend(stores=stores, caches=caches)


def _domain_factory(store: Any, domain: str) -> Callable[[str], Any]:
    def build(_session_id: str) -> Any:
        return getattr(store, domain)

    return build


def _locked(lock: asyncio.Lock | None) -> asyncio.Lock:
    return lock if lock is not None else asyncio.Lock()


class _AuthStore(WaAuthStore):
    """Auth credentials over a :class:`RecordMap` (mirrors memory)."""

    _KEY = "credentials"

    def __init__(self, records: RecordMap, lock: asyncio.Lock | None = None) -> None:
        self._records = records
        self._lock = _locked(lock)

    async def load(self) -> Any | None:
        return await self._records.get(self._KEY)

    async def save(self, credentials: Any) -> None:
        async with self._lock:
            await self._records.put(self._KEY, credentials)

    async def clear(self) -> None:
        async with self._lock:
            await self._records.reset()


class _SignalStore(WaSignalStore):
    """Registration info + signed pre-key over a :class:`RecordMap`."""

    _REGISTRATION = "registration"
    _SIGNED_PRE_KEY = "signed_pre_key"
    _ROTATION_TS = "signed_pre_key_rotation_ts"

    def __init__(self, records: RecordMap, lock: asyncio.Lock | None = None) -> None:
        self._records = records
        self._lock = _locked(lock)

    async def get_registration_info(self) -> Any | None:
        return await self._records.get(self._REGISTRATION)

    async def set_registration_info(self, info: Any) -> None:
        async with self._lock:
            await self._records.put(self._REGISTRATION, info)

    async def get_signed_pre_key(self) -> Any | None:
        return await self._records.get(self._SIGNED_PRE_KEY)

    async def set_signed_pre_key(self, record: Any) -> None:
        async with self._lock:
            await self._records.put(self._SIGNED_PRE_KEY, record)

    async def get_signed_pre_key_by_id(self, key_id: int) -> Any | None:
        current = await self._records.get(self._SIGNED_PRE_KEY)
        if current is None:
            return None
        return current if current.key_id == key_id else None

    async def set_signed_pre_key_rotation_ts(self, value: int | None) -> None:
        async with self._lock:
            if value is None:
                await self._records.remove(self._ROTATION_TS)
            else:
                await self._records.put(self._ROTATION_TS, value)

    async def get_signed_pre_key_rotation_ts(self) -> int | None:
        return await self._records.get(self._ROTATION_TS)

    async def clear(self) -> None:
        async with self._lock:
            await self._records.reset()


class _PreKeyStore(WaPreKeyStore):
    """One-time pre-keys over a :class:`RecordMap` (mirrors memory)."""

    _UPLOADED = "uploaded_ids"
    _SERVER_HAS = "server_has_pre_keys"
    _NEXT_ID = "next_pre_key_id"

    def __init__(self, records: RecordMap, lock: asyncio.Lock | None = None) -> None:
        self._records = records
        self._lock = _locked(lock)

    @staticmethod
    def _record_key(key_id: int) -> str:
        return f"key:{key_id}"

    async def _uploaded_ids(self) -> set[int]:
        raw = await self._records.get(self._UPLOADED)
        return set(raw) if raw is not None else set()

    async def _next_id(self) -> int:
        raw = await self._records.get(self._NEXT_ID)
        return int(raw) if raw is not None else 1

    async def put_pre_key(self, record: Any) -> None:
        async with self._lock:
            await self._records.put(self._record_key(record.key_id), record)

    async def get_or_gen_pre_keys(
        self,
        count: int | float,
        generator: Callable[[int], Any | Awaitable[Any]],
    ) -> list[Any]:
        if (
            isinstance(count, bool)
            or not isinstance(count, (int, float))
            or int(count) != count
            or abs(count) > _MAX_SAFE_INTEGER
            or count <= 0
        ):
            raise ValueError(f"invalid prekey count: {count}")
        wanted = int(count)
        async with self._lock:
            uploaded = await self._uploaded_ids()
            next_id = await self._next_id()
            items = await self._records.scan()
            available: list[Any] = []
            for key in sorted(
                int(name[4:]) for name in items if name.startswith("key:")
            ):
                if key in uploaded:
                    continue
                record = items[self._record_key(key)]
                if record is None:
                    continue
                available.append(record)
                if len(available) >= wanted:
                    return available
            while len(available) < wanted:
                generated = generator(next_id)
                next_id += 1
                record = (
                    await generated if inspect.isawaitable(generated) else generated
                )
                await self._records.put(self._record_key(record.key_id), record)
                available.append(record)
            await self._records.put(self._NEXT_ID, next_id)
            return available

    async def get_pre_key_by_id(self, key_id: int) -> Any | None:
        return await self._records.get(self._record_key(key_id))

    async def get_pre_keys_by_id(self, key_ids: list[int]) -> list[Any | None]:
        return [await self._records.get(self._record_key(key_id)) for key_id in key_ids]

    async def consume_pre_key_by_id(self, key_id: int) -> Any | None:
        async with self._lock:
            record = await self._records.get(self._record_key(key_id))
            if record is None:
                return None
            await self._records.remove(self._record_key(key_id))
            uploaded = await self._uploaded_ids()
            if key_id in uploaded:
                uploaded.discard(key_id)
                await self._records.put(self._UPLOADED, sorted(uploaded))
            return record

    async def get_or_gen_single_pre_key(
        self, generator: Callable[[int], Any | Awaitable[Any]]
    ) -> Any:
        records = await self.get_or_gen_pre_keys(1, generator)
        return records[0]

    async def mark_key_as_uploaded(self, key_id: int) -> None:
        async with self._lock:
            next_id = await self._next_id()
            if key_id < 0 or key_id >= next_id:
                raise ValueError(f"prekey {key_id} is out of boundary")
            items = await self._records.scan()
            uploaded = await self._uploaded_ids()
            for name in items:
                if not name.startswith("key:"):
                    continue
                if int(name[4:]) <= key_id:
                    uploaded.add(int(name[4:]))
            await self._records.put(self._UPLOADED, sorted(uploaded))

    async def set_server_has_pre_keys(self, value: bool) -> None:
        async with self._lock:
            await self._records.put(self._SERVER_HAS, value)

    async def get_server_has_pre_keys(self) -> bool:
        return bool(await self._records.get(self._SERVER_HAS))

    async def clear(self) -> None:
        async with self._lock:
            await self._records.reset()


class _SessionStore(WaSessionStore):
    """Signal sessions over a :class:`RecordMap` (mirrors memory)."""

    def __init__(self, records: RecordMap, lock: asyncio.Lock | None = None) -> None:
        self._records = records
        self._lock = _locked(lock)

    async def has_session(self, address: Any) -> bool:
        return await self._records.get(signal_address_key(address)) is not None

    async def has_sessions(self, addresses: Sequence[Any]) -> list[bool]:
        return [
            await self._records.get(signal_address_key(address)) is not None
            for address in addresses
        ]

    async def get_session(self, address: Any) -> Any | None:
        return await self._records.get(signal_address_key(address))

    async def get_sessions_batch(self, addresses: Sequence[Any]) -> list[Any | None]:
        return [
            await self._records.get(signal_address_key(address))
            for address in addresses
        ]

    async def set_session(self, address: Any, session: Any) -> None:
        async with self._lock:
            await self._records.put(signal_address_key(address), session)

    async def set_sessions_batch(self, entries: Sequence[Any]) -> None:
        async with self._lock:
            for entry in entries:
                await self._records.put(
                    signal_address_key(entry.address), entry.session
                )

    async def delete_session(self, address: Any) -> None:
        async with self._lock:
            await self._records.remove(signal_address_key(address))

    async def clear(self) -> None:
        async with self._lock:
            await self._records.reset()


class _IdentityStore(WaIdentityStore):
    """Remote Signal identities over a :class:`RecordMap` (mirrors memory)."""

    def __init__(self, records: RecordMap, lock: asyncio.Lock | None = None) -> None:
        self._records = records
        self._lock = _locked(lock)

    async def get_remote_identity(self, address: Any) -> bytes | None:
        return await self._records.get(signal_address_key(address))

    async def get_remote_identities(
        self, addresses: Sequence[Any]
    ) -> list[bytes | None]:
        return [
            await self._records.get(signal_address_key(address))
            for address in addresses
        ]

    async def set_remote_identity(self, address: Any, identity_key: bytes) -> None:
        async with self._lock:
            await self._records.put(signal_address_key(address), identity_key)

    async def set_remote_identities(self, entries: Sequence[Any]) -> None:
        async with self._lock:
            for entry in entries:
                await self._records.put(
                    signal_address_key(entry.address), entry.identity_key
                )

    async def clear(self) -> None:
        async with self._lock:
            await self._records.reset()


class _SenderKeyStore(WaSenderKeyStore):
    """Group sender keys over a :class:`RecordMap` (mirrors memory)."""

    def __init__(self, records: RecordMap, lock: asyncio.Lock | None = None) -> None:
        self._records = records
        self._lock = _locked(lock)

    @staticmethod
    def _sender_key(group_id: str, sender: Any) -> str:
        return f"key:{group_id}|{signal_address_key(sender)}"

    @staticmethod
    def _distribution_key(group_id: str, sender: Any) -> str:
        return f"dist:{group_id}|{signal_address_key(sender)}"

    async def upsert_sender_key(self, record: Any) -> None:
        async with self._lock:
            await self._records.put(
                self._sender_key(record.group_id, record.sender), record
            )

    async def upsert_sender_key_distribution(self, record: Any) -> None:
        async with self._lock:
            await self._records.put(
                self._distribution_key(record.group_id, record.sender), record
            )

    async def upsert_sender_key_distributions(self, records: Sequence[Any]) -> None:
        async with self._lock:
            for record in records:
                await self._records.put(
                    self._distribution_key(record.group_id, record.sender), record
                )

    async def get_group_sender_key_list(self, group_id: str) -> WaGroupSenderKeyList:
        items = await self._records.scan()
        sk_list = [
            record
            for name, record in items.items()
            if name.startswith("key:") and record.group_id == group_id
        ]
        sk_distrib_list = [
            record
            for name, record in items.items()
            if name.startswith("dist:") and record.group_id == group_id
        ]
        return WaGroupSenderKeyList(sk_list=sk_list, sk_distrib_list=sk_distrib_list)

    async def get_device_sender_key(self, group_id: str, sender: Any) -> Any | None:
        return await self._records.get(self._sender_key(group_id, sender))

    async def get_device_sender_key_distributions(
        self, group_id: str, senders: Sequence[Any]
    ) -> list[Any | None]:
        return [
            await self._records.get(self._distribution_key(group_id, sender))
            for sender in senders
        ]

    async def delete_device_sender_key(
        self, target: Any, group_id: str | None = None
    ) -> int:
        async with self._lock:
            return await self._delete_matching(target, group_id)

    async def mark_forget_sender_key(
        self, group_id: str, participants: Sequence[Any]
    ) -> int:
        async with self._lock:
            deleted = 0
            for participant in participants:
                deleted += await self._delete_matching(participant, group_id)
            return deleted

    async def _delete_matching(self, target: Any, group_id: str | None) -> int:
        wanted = signal_address_key(target)
        items = await self._records.scan()
        deleted = 0
        for name, record in items.items():
            if not (name.startswith("key:") or name.startswith("dist:")):
                continue
            same_group = True if not group_id else record.group_id == group_id
            if same_group and signal_address_key(record.sender) == wanted:
                if await self._records.remove(name):
                    deleted += 1
        return deleted

    async def clear(self) -> None:
        async with self._lock:
            await self._records.reset()


class _AppStateStore(WaAppStateStore):
    """App-state sync keys and collections over a :class:`RecordMap`."""

    def __init__(self, records: RecordMap, lock: asyncio.Lock | None = None) -> None:
        self._records = records
        self._lock = _locked(lock)

    @staticmethod
    def _sync_name(key_id: bytes) -> str:
        return f"sync:{_sync_key_hex(key_id)}"

    @staticmethod
    def _collection_name(collection: str) -> str:
        return f"col:{collection}"

    async def export_data(self) -> WaAppStateStoreData:
        items = await self._records.scan()
        collections: dict[str, WaAppStateCollectionVersion] = {}
        keys: list[WaAppStateSyncKey] = []
        for name, value in items.items():
            if name.startswith("sync:"):
                keys.append(value)
            elif name.startswith("col:"):
                state = value
                collections[name[4:]] = WaAppStateCollectionVersion(
                    version=state.version,
                    hash=state.hash,
                    index_value_map=dict(state.index_value_map),
                )
        return WaAppStateStoreData(keys=keys, collections=collections)

    async def upsert_sync_keys(self, keys: Sequence[Any]) -> int:
        inserted = 0
        async with self._lock:
            for key in keys:
                name = self._sync_name(key.key_id)
                existing = await self._records.get(name)
                if existing is not None and existing.key_data == key.key_data:
                    continue
                await self._records.put(name, key)
                inserted += 1
        return inserted

    async def get_sync_keys_batch(self, key_ids: Sequence[bytes]) -> list[Any | None]:
        return [await self._records.get(self._sync_name(key_id)) for key_id in key_ids]

    async def get_sync_key_data(self, key_id: bytes) -> bytes | None:
        record = await self._records.get(self._sync_name(key_id))
        return record.key_data if record is not None else None

    async def get_sync_key_data_batch(
        self, key_ids: Sequence[bytes]
    ) -> list[bytes | None]:
        return [await self.get_sync_key_data(key_id) for key_id in key_ids]

    async def get_active_sync_key(self) -> Any | None:
        items = await self._records.scan()
        keys = [value for name, value in items.items() if name.startswith("sync:")]
        return pick_active_sync_key(keys)

    async def get_collection_state(
        self, collection: str
    ) -> WaAppStateCollectionStoreState:
        states = await self.get_collection_states([collection])
        return states[0]

    async def get_collection_states(
        self, collections: Sequence[str]
    ) -> list[WaAppStateCollectionStoreState]:
        result: list[WaAppStateCollectionStoreState] = []
        async with self._lock:
            for collection in collections:
                state = await self._records.get(self._collection_name(collection))
                if state is None:
                    state = WaAppStateCollectionStoreState(
                        initialized=False,
                        version=0,
                        hash=APP_STATE_EMPTY_LT_HASH,
                        index_value_map={},
                    )
                    await self._records.put(self._collection_name(collection), state)
                result.append(state)
        return result

    async def set_collection_states(
        self, updates: Sequence[WaAppStateCollectionStateUpdate]
    ) -> None:
        async with self._lock:
            for update in updates:
                await self._records.put(
                    self._collection_name(update.collection),
                    WaAppStateCollectionStoreState(
                        initialized=True,
                        version=update.version,
                        hash=update.hash,
                        index_value_map=dict(update.index_value_map),
                    ),
                )

    async def clear(self) -> None:
        async with self._lock:
            await self._records.reset()


class _MessageStore(WaMessageStore):
    """Durable per-thread message archive over a :class:`RecordMap`."""

    def __init__(self, records: RecordMap, lock: asyncio.Lock | None = None) -> None:
        self._records = records
        self._lock = _locked(lock)

    async def upsert(self, record: WaStoredMessageRecord) -> None:
        async with self._lock:
            await self._records.put(record.id, record)

    async def upsert_batch(self, records: Sequence[WaStoredMessageRecord]) -> None:
        async with self._lock:
            for record in records:
                await self._records.put(record.id, record)

    async def get_by_id(self, id: str) -> WaStoredMessageRecord | None:
        return await self._records.get(id)

    async def list_by_thread(
        self,
        thread_jid: str,
        limit: int | None = None,
        before_timestamp_ms: int | None = None,
    ) -> list[WaStoredMessageRecord]:
        normalized_limit = normalize_query_limit(limit, 50)
        items = await self._records.scan()
        records = [
            record
            for record in items.values()
            if record.thread_jid == thread_jid
            and not (
                before_timestamp_ms is not None
                and (
                    record.timestamp_ms is None
                    or record.timestamp_ms >= before_timestamp_ms
                )
            )
        ]
        records.sort(
            key=lambda record: (
                record.timestamp_ms if record.timestamp_ms is not None else 0
            ),
            reverse=True,
        )
        del records[normalized_limit:]
        return records

    async def delete_by_id(self, id: str) -> int:
        async with self._lock:
            return 1 if await self._records.remove(id) else 0

    async def clear(self) -> None:
        async with self._lock:
            await self._records.reset()


class _ThreadStore(WaThreadStore):
    """User-facing chat archive over a :class:`RecordMap`."""

    def __init__(self, records: RecordMap, lock: asyncio.Lock | None = None) -> None:
        self._records = records
        self._lock = _locked(lock)

    async def upsert(self, record: WaStoredThreadRecord) -> None:
        async with self._lock:
            await self._records.put(record.jid, record)

    async def upsert_batch(self, records: Sequence[WaStoredThreadRecord]) -> None:
        async with self._lock:
            for record in records:
                await self._records.put(record.jid, record)

    async def get_by_jid(self, jid: str) -> WaStoredThreadRecord | None:
        return await self._records.get(jid)

    async def list(self, limit: int | None = None) -> list[WaStoredThreadRecord]:
        normalized_limit = normalize_query_limit(limit, 100)
        items = await self._records.scan()
        out = list(items.values())
        del out[normalized_limit:]
        return out

    async def delete_by_jid(self, jid: str) -> int:
        async with self._lock:
            return 1 if await self._records.remove(jid) else 0

    async def clear(self) -> None:
        async with self._lock:
            await self._records.reset()


class _ContactStore(WaContactStore):
    """Cached address book over a :class:`RecordMap` (mirrors memory)."""

    def __init__(self, records: RecordMap, lock: asyncio.Lock | None = None) -> None:
        self._records = records
        self._lock = _locked(lock)

    @staticmethod
    def _phone_name(phone_number: str) -> str:
        return f"\x00pn:{phone_number}"

    async def _write_record(self, record: WaStoredContactRecord) -> None:
        previous = await self._records.get(record.jid)
        merged = merge_contact_records(previous, record)
        await self._records.put(merged.jid, merged)
        if (
            previous is not None
            and previous.phone_number
            and previous.phone_number != merged.phone_number
            and await self._records.get(self._phone_name(previous.phone_number))
            == merged.jid
        ):
            await self._records.remove(self._phone_name(previous.phone_number))
        if merged.phone_number:
            await self._records.put(self._phone_name(merged.phone_number), merged.jid)

    async def upsert(self, record: WaStoredContactRecord) -> None:
        async with self._lock:
            await self._write_record(record)

    async def upsert_batch(self, records: Sequence[WaStoredContactRecord]) -> None:
        async with self._lock:
            for record in records:
                await self._write_record(record)

    async def get_by_jid(self, jid: str) -> WaStoredContactRecord | None:
        direct: WaStoredContactRecord | str | None = await self._records.get(jid)
        if direct is not None and not isinstance(direct, str):
            return direct
        if is_user_jid(jid):
            return await self.get_by_phone_number(jid)
        return None

    async def get_by_phone_number(self, pn: str) -> WaStoredContactRecord | None:
        jid: str | None = await self._records.get(self._phone_name(pn))
        if jid is None:
            return None
        record: WaStoredContactRecord | str | None = await self._records.get(jid)
        return None if isinstance(record, str) else record

    async def delete_by_jid(self, jid: str) -> int:
        async with self._lock:
            existing = await self._records.get(jid)
            if existing is None or isinstance(existing, str):
                return 0
            await self._records.remove(jid)
            if (
                existing.phone_number
                and await self._records.get(self._phone_name(existing.phone_number))
                == jid
            ):
                await self._records.remove(self._phone_name(existing.phone_number))
            return 1

    async def clear(self) -> None:
        async with self._lock:
            await self._records.reset()


class _PrivacyTokenStore(WaPrivacyTokenStore):
    """Cached per-JID privacy tokens over a :class:`RecordMap`."""

    def __init__(self, records: RecordMap, lock: asyncio.Lock | None = None) -> None:
        self._records = records
        self._lock = _locked(lock)

    async def _write_record(self, record: WaStoredPrivacyTokenRecord) -> None:
        existing = await self._records.get(record.jid)
        merged = (
            merge_privacy_token_record(existing, record)
            if existing is not None
            else record
        )
        await self._records.put(record.jid, merged)

    async def upsert(self, record: WaStoredPrivacyTokenRecord) -> None:
        async with self._lock:
            await self._write_record(record)

    async def upsert_batch(self, records: Sequence[WaStoredPrivacyTokenRecord]) -> None:
        async with self._lock:
            for record in records:
                await self._write_record(record)

    async def get_by_jid(self, jid: str) -> WaStoredPrivacyTokenRecord | None:
        return await self._records.get(jid)

    async def delete_by_jid(self, jid: str) -> int:
        async with self._lock:
            return 1 if await self._records.remove(jid) else 0

    async def clear(self) -> None:
        async with self._lock:
            await self._records.reset()

    async def destroy(self) -> None:
        await self.clear()


class _RetryStore(WaRetryStore):
    """Outbound retry/replay state over a :class:`RecordMap` (mirrors memory).

    Outbound records live under ``out:<message_id>`` and carry their own
    ``expires_at_ms``; inbound counters live under ``in:<message_id>|<jid>``
    as ``{"count": ..., "expires_at_ms": ...}`` dicts.
    """

    def __init__(
        self,
        records: RecordMap,
        ttl_ms: int | float = _DEFAULT_RETRY_TTL_MS,
        lock: asyncio.Lock | None = None,
    ) -> None:
        self._records = records
        self._ttl_ms = validate_ttl_ms(ttl_ms, "ttl_ms")
        self._lock = _locked(lock)

    @staticmethod
    def _outbound_name(message_id: str) -> str:
        return f"out:{message_id}"

    @staticmethod
    def _inbound_name(message_id: str, requester_jid: str) -> str:
        return f"in:{message_id}|{requester_jid}"

    async def get_ttl_ms(self) -> int | None:
        return int(self._ttl_ms)

    async def supports_raw_replay_payload(self) -> bool:
        return True

    async def destroy(self) -> None:
        await self.clear()

    async def get_outbound_requester_status(
        self, message_id: str, requester_device_jid: str
    ) -> WaRetryRequesterStatus | None:
        current = await self._records.get(self._outbound_name(message_id))
        if current is None:
            return None
        eligible = current.eligible_requester_device_jids
        if not eligible:
            return None
        if requester_device_jid not in set(eligible):
            return WaRetryRequesterStatus(eligible=False, delivered=False)
        delivered = current.delivered_requester_device_jids
        if delivered is not None and requester_device_jid in delivered:
            return WaRetryRequesterStatus(eligible=True, delivered=True)
        return WaRetryRequesterStatus(eligible=True, delivered=False)

    async def upsert_outbound_message(self, record: Any) -> None:
        eligible = record.eligible_requester_device_jids
        delivered = record.delivered_requester_device_jids
        stored = replace_record_field(
            record,
            "eligible_requester_device_jids",
            list(eligible) if eligible is not None else None,
        )
        stored = replace_record_field(
            stored,
            "delivered_requester_device_jids",
            list(delivered) if delivered is not None else None,
        )
        async with self._lock:
            await self._records.put(self._outbound_name(record.message_id), stored)

    async def delete_outbound_message(self, message_id: str) -> int:
        async with self._lock:
            return (
                1 if await self._records.remove(self._outbound_name(message_id)) else 0
            )

    async def get_outbound_message(self, message_id: str) -> Any | None:
        return await self._records.get(self._outbound_name(message_id))

    async def update_outbound_message_state(
        self, message_id: str, state: Any, updated_at_ms: int, expires_at_ms: int
    ) -> None:
        async with self._lock:
            current = await self._records.get(self._outbound_name(message_id))
            if current is None:
                return
            stored = replace_record_field(current, "state", state)
            stored = replace_record_field(stored, "updated_at_ms", updated_at_ms)
            stored = replace_record_field(stored, "expires_at_ms", expires_at_ms)
            await self._records.put(self._outbound_name(message_id), stored)

    async def mark_outbound_requester_delivered(
        self,
        message_id: str,
        requester_device_jid: str,
        updated_at_ms: int,
        expires_at_ms: int,
    ) -> None:
        async with self._lock:
            current = await self._records.get(self._outbound_name(message_id))
            if current is None:
                return
            delivered = set(current.delivered_requester_device_jids or [])
            delivered.add(requester_device_jid)
            stored = replace_record_field(
                current, "delivered_requester_device_jids", list(delivered)
            )
            stored = replace_record_field(stored, "updated_at_ms", updated_at_ms)
            stored = replace_record_field(stored, "expires_at_ms", expires_at_ms)
            await self._records.put(self._outbound_name(message_id), stored)

    async def increment_inbound_counter(
        self,
        message_id: str,
        requester_jid: str,
        updated_at_ms: int,
        expires_at_ms: int,
    ) -> int:
        _ = updated_at_ms
        async with self._lock:
            name = self._inbound_name(message_id, requester_jid)
            current = await self._records.get(name)
            count = int(current["count"]) + 1 if current is not None else 1
            await self._records.put(
                name, {"count": count, "expires_at_ms": expires_at_ms}
            )
            return count

    async def cleanup_expired(self, now_ms: int) -> int:
        removed = 0
        async with self._lock:
            for name, value in (await self._records.scan()).items():
                expires_at_ms: Any
                if name.startswith("out:"):
                    expires_at_ms = value.expires_at_ms
                elif name.startswith("in:"):
                    expires_at_ms = value["expires_at_ms"]
                else:
                    continue
                if expires_at_ms > now_ms:
                    continue
                if await self._records.remove(name):
                    removed += 1
        return removed

    async def clear(self) -> None:
        async with self._lock:
            await self._records.reset()


class _GroupMetadataStore(WaGroupMetadataStore):
    """Cached group metadata with TTL expiry over a :class:`RecordMap`."""

    def __init__(
        self,
        records: RecordMap,
        ttl_ms: int | float = _DEFAULT_GROUP_METADATA_TTL_MS,
        lock: asyncio.Lock | None = None,
    ) -> None:
        self._records = records
        self._ttl_ms = validate_ttl_ms(ttl_ms, "ttl_ms")
        self._lock = _locked(lock)

    async def destroy(self) -> None:
        await self.clear()

    async def upsert_group_metadata(self, snapshot: WaGroupMetadataSnapshot) -> None:
        async with self._lock:
            await self._records.put(
                snapshot.group_jid,
                {
                    "record": snapshot,
                    "expires_at_ms": snapshot.updated_at_ms + self._ttl_ms,
                },
            )

    async def get_group_metadata(
        self, group_jid: str, now_ms: int | None = None
    ) -> WaGroupMetadataSnapshot | None:
        now = utcnow_ms() if now_ms is None else now_ms
        entry = await self._records.get(group_jid)
        if entry is None:
            return None
        if entry["expires_at_ms"] <= now:
            async with self._lock:
                await self._records.remove(group_jid)
            return None
        snapshot: WaGroupMetadataSnapshot | None = entry["record"]
        return snapshot

    async def delete_group_metadata(self, group_jid: str) -> int:
        async with self._lock:
            return 1 if await self._records.remove(group_jid) else 0

    async def cleanup_expired(self, now_ms: int) -> int:
        removed = 0
        async with self._lock:
            for name, entry in (await self._records.scan()).items():
                if entry["expires_at_ms"] > now_ms:
                    continue
                if await self._records.remove(name):
                    removed += 1
        return removed

    async def clear(self) -> None:
        async with self._lock:
            await self._records.reset()


class _ChatMetadataStore(WaChatMetadataStore):
    """Cached per-chat state with TTL expiry over a :class:`RecordMap`."""

    def __init__(
        self,
        records: RecordMap,
        ttl_ms: int | float = _DEFAULT_CHAT_METADATA_TTL_MS,
        lock: asyncio.Lock | None = None,
    ) -> None:
        self._records = records
        self._ttl_ms = validate_ttl_ms(ttl_ms, "ttl_ms")
        self._lock = _locked(lock)

    async def destroy(self) -> None:
        await self.clear()

    async def upsert_chat_metadata(self, snapshot: WaChatMetadataSnapshot) -> None:
        async with self._lock:
            await self._records.put(
                snapshot.chat_jid,
                {
                    "record": snapshot,
                    "expires_at_ms": snapshot.updated_at_ms + self._ttl_ms,
                },
            )

    async def get_chat_metadata(
        self, chat_jid: str, now_ms: int | None = None
    ) -> WaChatMetadataSnapshot | None:
        now = utcnow_ms() if now_ms is None else now_ms
        entry = await self._records.get(chat_jid)
        if entry is None:
            return None
        if entry["expires_at_ms"] <= now:
            async with self._lock:
                await self._records.remove(chat_jid)
            return None
        snapshot: WaChatMetadataSnapshot | None = entry["record"]
        return snapshot

    async def delete_chat_metadata(self, chat_jid: str) -> int:
        async with self._lock:
            return 1 if await self._records.remove(chat_jid) else 0

    async def cleanup_expired(self, now_ms: int) -> int:
        removed = 0
        async with self._lock:
            for name, entry in (await self._records.scan()).items():
                if entry["expires_at_ms"] > now_ms:
                    continue
                if await self._records.remove(name):
                    removed += 1
        return removed

    async def clear(self) -> None:
        async with self._lock:
            await self._records.reset()


class _DeviceListStore(WaDeviceListStore):
    """Cached per-user device lists with TTL expiry over a :class:`RecordMap`.

    Snapshots live under their ``user_jid``; the alternate-JID reverse
    index lives under ``"\\x00alt:<jid>"`` keys in the same map so it is
    durable too (JIDs never contain ``\\x00``).
    """

    def __init__(
        self,
        records: RecordMap,
        ttl_ms: int | float = _DEFAULT_DEVICE_LIST_TTL_MS,
        lock: asyncio.Lock | None = None,
    ) -> None:
        self._records = records
        self._ttl_ms = validate_ttl_ms(ttl_ms, "ttl_ms")
        self._lock = _locked(lock)

    @staticmethod
    def _alt_name(jid: str) -> str:
        return f"\x00alt:{jid}"

    def _wrap(self, snapshot: WaDeviceListSnapshot) -> dict[str, Any]:
        return {
            "record": snapshot,
            "expires_at_ms": snapshot.updated_at_ms + self._ttl_ms,
        }

    async def _read_live(
        self, user_jid: str, now_ms: int | float
    ) -> WaDeviceListSnapshot | None:
        entry = await self._records.get(user_jid)
        if entry is None or not isinstance(entry, dict):
            return None
        if entry["expires_at_ms"] <= now_ms:
            expired: WaDeviceListSnapshot = entry["record"]
            if expired.alt_user_jid:
                await self._records.remove(self._alt_name(expired.alt_user_jid))
            await self._records.remove(user_jid)
            return None
        live: WaDeviceListSnapshot | None = entry["record"]
        return live

    async def destroy(self) -> None:
        await self.clear()

    async def upsert_user_devices_batch(
        self, snapshots: Sequence[WaDeviceListSnapshot]
    ) -> None:
        async with self._lock:
            for snapshot in snapshots:
                previous = await self._records.get(snapshot.user_jid)
                if (
                    isinstance(previous, dict)
                    and previous["record"].alt_user_jid
                    and previous["record"].alt_user_jid != snapshot.alt_user_jid
                ):
                    await self._records.remove(
                        self._alt_name(previous["record"].alt_user_jid)
                    )
                await self._records.put(snapshot.user_jid, self._wrap(snapshot))
                if snapshot.alt_user_jid:
                    await self._records.put(
                        self._alt_name(snapshot.alt_user_jid), snapshot.user_jid
                    )

    async def get_user_devices_batch(
        self, user_jids: Sequence[str], now_ms: int | None = None
    ) -> list[WaDeviceListSnapshot | None]:
        now = utcnow_ms() if now_ms is None else now_ms
        async with self._lock:
            return [await self._read_live(user_jid, now) for user_jid in user_jids]

    async def find_by_any_user_jid(
        self, jid: str, now_ms: int | None = None
    ) -> WaDeviceListSnapshot | None:
        now = utcnow_ms() if now_ms is None else now_ms
        async with self._lock:
            direct = await self._read_live(jid, now)
            if direct is not None:
                return direct
            primary = await self._records.get(self._alt_name(jid))
            if primary is None or not isinstance(primary, str):
                return None
            return await self._read_live(primary, now)

    async def delete_user_devices(self, user_jid: str) -> int:
        async with self._lock:
            entry = await self._records.get(user_jid)
            if entry is None or not isinstance(entry, dict):
                return 0
            if entry["record"].alt_user_jid:
                await self._records.remove(self._alt_name(entry["record"].alt_user_jid))
            await self._records.remove(user_jid)
            return 1

    async def cleanup_expired(self, now_ms: int) -> int:
        removed = 0
        async with self._lock:
            for name, entry in (await self._records.scan()).items():
                if name.startswith("\x00alt:") or not isinstance(entry, dict):
                    continue
                if entry["expires_at_ms"] > now_ms:
                    continue
                if entry["record"].alt_user_jid:
                    await self._records.remove(
                        self._alt_name(entry["record"].alt_user_jid)
                    )
                if await self._records.remove(name):
                    removed += 1
        return removed

    async def clear(self) -> None:
        async with self._lock:
            await self._records.reset()


class _MessageSecretStore(WaMessageSecretStore):
    """Per-message secrets with TTL expiry over a :class:`RecordMap`."""

    def __init__(
        self,
        records: RecordMap,
        ttl_ms: int | float = _DEFAULT_MESSAGE_SECRET_TTL_MS,
        lock: asyncio.Lock | None = None,
    ) -> None:
        self._records = records
        self._ttl_ms = validate_ttl_ms(ttl_ms, "ttl_ms")
        self._lock = _locked(lock)

    def _wrap(self, entry: WaMessageSecretEntry) -> dict[str, Any]:
        return {
            "record": entry,
            "expires_at_ms": float(utcnow_ms()) + self._ttl_ms,
        }

    @staticmethod
    def _live(
        entry: dict[str, Any] | None, now_ms: float | int
    ) -> WaMessageSecretEntry | None:
        if entry is None:
            return None
        if entry["expires_at_ms"] <= now_ms:
            return None
        live: WaMessageSecretEntry | None = entry["record"]
        return live

    async def get(
        self, message_id: str, now_ms: int | None = None
    ) -> WaMessageSecretEntry | None:
        now = float(utcnow_ms()) if now_ms is None else now_ms
        entry = await self._records.get(message_id)
        live = self._live(entry, now)
        if live is None and entry is not None:
            async with self._lock:
                await self._records.remove(message_id)
        return live

    async def get_batch(
        self, message_ids: Sequence[str], now_ms: int | None = None
    ) -> list[WaMessageSecretEntry | None]:
        now = float(utcnow_ms()) if now_ms is None else now_ms
        result: list[WaMessageSecretEntry | None] = []
        async with self._lock:
            for message_id in message_ids:
                entry = await self._records.get(message_id)
                live = self._live(entry, now)
                if live is None and entry is not None:
                    await self._records.remove(message_id)
                result.append(live)
        return result

    async def set(self, message_id: str, entry: WaMessageSecretEntry) -> None:
        async with self._lock:
            await self._records.put(message_id, self._wrap(entry))

    async def set_batch(self, entries: Sequence[WaMessageSecretEntryWithId]) -> None:
        async with self._lock:
            for item in entries:
                await self._records.put(item.message_id, self._wrap(item.entry))

    async def cleanup_expired(self, now_ms: int) -> int:
        removed = 0
        async with self._lock:
            for name, entry in (await self._records.scan()).items():
                if entry["expires_at_ms"] > now_ms:
                    continue
                if await self._records.remove(name):
                    removed += 1
        return removed

    async def clear(self) -> None:
        async with self._lock:
            await self._records.reset()

    async def destroy(self) -> None:
        await self.clear()
