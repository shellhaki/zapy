"""JSON-file public store (``zapy.stores.JsonFileStore``).

``JsonFileStore`` persists every domain in one JSON file: a
``{domain: {key: value}}`` document of JSON-native data. Writes are
atomic (temporary file plus :func:`os.replace`, flushed and fsynced),
blocking file IO runs in :func:`asyncio.to_thread`, and a shared lock
serializes access. A fresh instance re-reads the file when it changed
on disk, so reopening ``path`` restores the session.

Domain logic lives in :mod:`zapy.stores.base` (shared with the SQLite
backend); this module only maps domains to document sections.

Example:
    >>> import asyncio
    >>> from zapy.stores.json_file import JsonFileStore
    >>> async def main(tmp: str) -> None:
    ...     store = JsonFileStore(tmp)
    ...     await store.threads.clear()
    >>> asyncio.run(main("/tmp/zapy-example.json"))
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

from zapy._store.contracts.appstate import WaAppStateStore
from zapy._store.contracts.auth import WaAuthStore
from zapy._store.contracts.chat_metadata import WaChatMetadataStore
from zapy._store.contracts.contact import WaContactStore
from zapy._store.contracts.device_list import WaDeviceListStore
from zapy._store.contracts.group_metadata import WaGroupMetadataStore
from zapy._store.contracts.identity import WaIdentityStore
from zapy._store.contracts.message import WaMessageStore
from zapy._store.contracts.message_secret import WaMessageSecretStore
from zapy._store.contracts.pre_key import WaPreKeyStore
from zapy._store.contracts.privacy_token import WaPrivacyTokenStore
from zapy._store.contracts.retry import WaRetryStore
from zapy._store.contracts.sender_key import WaSenderKeyStore
from zapy._store.contracts.session import WaSessionStore
from zapy._store.contracts.signal import WaSignalStore
from zapy._store.contracts.thread import WaThreadStore
from zapy._store.create_store import WaStoreBackend
from zapy.stores.base import (
    RecordMap,
    _AppStateStore,
    _AuthStore,
    _ChatMetadataStore,
    _ContactStore,
    _DeviceListStore,
    _GroupMetadataStore,
    _IdentityStore,
    _MessageSecretStore,
    _MessageStore,
    _PreKeyStore,
    _PrivacyTokenStore,
    _RetryStore,
    _SenderKeyStore,
    _SessionStore,
    _SignalStore,
    _ThreadStore,
    decode_jsonable,
    encode_jsonable,
    to_wa_backend,
)

__all__ = ["JsonFileStore"]

_DOMAINS: tuple[str, ...] = (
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
    "retry",
    "group_metadata",
    "chat_metadata",
    "device_list",
    "message_secret",
)


class _JsonDoc:
    """One JSON document holding every domain's encoded entries.

    ``_data`` maps domain to key to JSON-native value. Callers must hold
    the store lock across load/mutate/save sequences; file IO itself is
    synchronous and runs in a worker thread.
    """

    def __init__(self, path: str) -> None:
        self._path = path
        self._data: dict[str, dict[str, Any]] | None = None
        self._mtime_ns = 0.0

    def _sync_read(self) -> tuple[dict[str, Any], float] | None:
        try:
            with open(self._path, encoding="utf-8") as handle:
                raw = json.load(handle)
        except FileNotFoundError:
            return None
        mtime = os.path.getmtime(self._path)
        if not isinstance(raw, dict):
            raise TypeError(f"store file is not a JSON object: {self._path}")
        return raw, mtime

    def _sync_write(self, snapshot: dict[str, Any]) -> float:
        tmp_path = f"{self._path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as handle:
            json.dump(snapshot, handle, separators=(",", ":"), sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, self._path)
        return os.path.getmtime(self._path)

    async def _ensure_loaded(self) -> dict[str, dict[str, Any]]:
        loaded = await asyncio.to_thread(self._sync_read)
        if loaded is None:
            if self._data is None:
                self._data = {}
            return self._data
        raw, mtime_ns = loaded
        if self._data is None or mtime_ns != self._mtime_ns:
            data: dict[str, dict[str, Any]] = {}
            for domain, entries in raw.items():
                if isinstance(entries, dict):
                    data[str(domain)] = dict(entries)
            self._data = data
            self._mtime_ns = mtime_ns
        assert self._data is not None
        return self._data

    async def _save(self, data: dict[str, dict[str, Any]]) -> None:
        snapshot = {domain: dict(entries) for domain, entries in data.items()}
        self._mtime_ns = await asyncio.to_thread(self._sync_write, snapshot)


class _JsonMap(RecordMap):
    """One document section as a :class:`RecordMap` (keys to JSON values).

    Values are encoded on write and decoded on read. Re-putting a key
    refreshes its position, mirroring the memory backends.
    """

    def __init__(self, doc: _JsonDoc, domain: str) -> None:
        self._doc = doc
        self._domain = domain

    async def _section(self) -> dict[str, Any]:
        data = await self._doc._ensure_loaded()
        return data.setdefault(self._domain, {})

    async def get(self, key: str) -> Any | None:
        section = await self._section()
        if key not in section:
            return None
        return decode_jsonable(section[key])

    async def put(self, key: str, value: Any) -> None:
        data = await self._doc._ensure_loaded()
        section = data.setdefault(self._domain, {})
        section.pop(key, None)
        section[key] = encode_jsonable(value)
        await self._doc._save(data)

    async def remove(self, key: str) -> bool:
        data = await self._doc._ensure_loaded()
        section = data.setdefault(self._domain, {})
        if key not in section:
            return False
        del section[key]
        await self._doc._save(data)
        return True

    async def scan(self) -> dict[str, Any]:
        section = await self._section()
        return {key: decode_jsonable(value) for key, value in section.items()}

    async def reset(self) -> None:
        data = await self._doc._ensure_loaded()
        data[self._domain] = {}
        await self._doc._save(data)


class JsonFileStore:
    """JSON-file-backed store: human-readable, fully durable, one file.

    ``path`` is the JSON document (parent directories are created; the
    file is created on first write). Every domain defaults to its section
    in this file; pass a per-domain store to override one domain
    (mirrors ``createStore``'s per-domain providers). TTLs for the cache
    domains default to the memory backends' values.

    Example:
        >>> store = JsonFileStore("/tmp/zapy-auth.json")
        >>> store.path
        '/tmp/zapy-auth.json'
    """

    def __init__(
        self,
        path: str | Path,
        *,
        retry_ttl_ms: int | float = 60 * 1000,
        group_metadata_ttl_ms: int | float = 5 * 60 * 1000,
        chat_metadata_ttl_ms: int | float = 30 * 60 * 1000,
        device_list_ttl_ms: int | float = 5 * 60 * 1000,
        message_secret_ttl_ms: int | float = 30 * 60 * 1000,
        auth: WaAuthStore | None = None,
        signal: WaSignalStore | None = None,
        pre_key: WaPreKeyStore | None = None,
        session: WaSessionStore | None = None,
        identity: WaIdentityStore | None = None,
        sender_key: WaSenderKeyStore | None = None,
        app_state: WaAppStateStore | None = None,
        messages: WaMessageStore | None = None,
        threads: WaThreadStore | None = None,
        contacts: WaContactStore | None = None,
        privacy_token: WaPrivacyTokenStore | None = None,
        retry: WaRetryStore | None = None,
        group_metadata: WaGroupMetadataStore | None = None,
        chat_metadata: WaChatMetadataStore | None = None,
        device_list: WaDeviceListStore | None = None,
        message_secret: WaMessageSecretStore | None = None,
    ) -> None:
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        doc = _JsonDoc(self.path)
        lock = asyncio.Lock()

        def section(name: str) -> _JsonMap:
            return _JsonMap(doc, name)

        self.auth: WaAuthStore = (
            auth if auth is not None else _AuthStore(section("auth"), lock)
        )
        self.signal: WaSignalStore = (
            signal if signal is not None else _SignalStore(section("signal"), lock)
        )
        self.pre_key: WaPreKeyStore = (
            pre_key if pre_key is not None else _PreKeyStore(section("pre_key"), lock)
        )
        self.session: WaSessionStore = (
            session if session is not None else _SessionStore(section("session"), lock)
        )
        self.identity: WaIdentityStore = (
            identity
            if identity is not None
            else _IdentityStore(section("identity"), lock)
        )
        self.sender_key: WaSenderKeyStore = (
            sender_key
            if sender_key is not None
            else _SenderKeyStore(section("sender_key"), lock)
        )
        self.app_state: WaAppStateStore = (
            app_state
            if app_state is not None
            else _AppStateStore(section("app_state"), lock)
        )
        self.messages: WaMessageStore = (
            messages
            if messages is not None
            else _MessageStore(section("messages"), lock)
        )
        self.threads: WaThreadStore = (
            threads if threads is not None else _ThreadStore(section("threads"), lock)
        )
        self.contacts: WaContactStore = (
            contacts
            if contacts is not None
            else _ContactStore(section("contacts"), lock)
        )
        self.privacy_token: WaPrivacyTokenStore = (
            privacy_token
            if privacy_token is not None
            else _PrivacyTokenStore(section("privacy_token"), lock)
        )
        self.retry: WaRetryStore = (
            retry
            if retry is not None
            else _RetryStore(section("retry"), retry_ttl_ms, lock)
        )
        self.group_metadata: WaGroupMetadataStore = (
            group_metadata
            if group_metadata is not None
            else _GroupMetadataStore(
                section("group_metadata"), group_metadata_ttl_ms, lock
            )
        )
        self.chat_metadata: WaChatMetadataStore = (
            chat_metadata
            if chat_metadata is not None
            else _ChatMetadataStore(
                section("chat_metadata"), chat_metadata_ttl_ms, lock
            )
        )
        self.device_list: WaDeviceListStore = (
            device_list
            if device_list is not None
            else _DeviceListStore(section("device_list"), device_list_ttl_ms, lock)
        )
        self.message_secret: WaMessageSecretStore = (
            message_secret
            if message_secret is not None
            else _MessageSecretStore(
                section("message_secret"), message_secret_ttl_ms, lock
            )
        )

    def to_backend(self) -> WaStoreBackend:
        """Adapt this store into a ``WaStoreBackend`` for ``create_store``.

        Example:
            >>> backend = JsonFileStore("/tmp/zapy-be.json").to_backend()
            >>> "contacts" in backend.stores and "retry" in backend.caches
            True
        """
        return to_wa_backend(self)

    async def clear(self) -> None:
        """Drop every record in every domain of this store.

        Example:
            >>> import asyncio
            >>> async def main() -> None:
            ...     await JsonFileStore("/tmp/zapy-clear.json").clear()
            >>> asyncio.run(main())
        """
        await asyncio.gather(
            self.auth.clear(),
            self.signal.clear(),
            self.pre_key.clear(),
            self.session.clear(),
            self.identity.clear(),
            self.sender_key.clear(),
            self.app_state.clear(),
            self.messages.clear(),
            self.threads.clear(),
            self.contacts.clear(),
            self.privacy_token.clear(),
            self.retry.clear(),
            self.group_metadata.clear(),
            self.chat_metadata.clear(),
            self.device_list.clear(),
            self.message_secret.clear(),
        )

    def __repr__(self) -> str:
        return f"{type(self).__name__}(path={self.path!r})"
