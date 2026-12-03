"""SQLite public store (``zapy.stores.SqliteStore``).

``SqliteStore`` persists every domain in a SQLite file (stdlib
:mod:`sqlite3`): one table per domain holding JSON blobs, keyed by record
key, plus key/value rows for single records. Every write commits before
it returns, so data survives process exit. Blocking calls run in
:func:`asyncio.to_thread`; one shared lock serializes access.

Domain logic lives in :mod:`zapy.stores.base` (shared with the JSON-file
backend); this module only maps domains to tables.

Example:
    >>> import asyncio
    >>> from zapy.stores.sqlite import SqliteStore
    >>> async def main(tmp: str) -> None:
    ...     store = SqliteStore(tmp)
    ...     await store.threads.clear()
    >>> asyncio.run(main("/tmp/zapy-example.sqlite"))
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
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

__all__ = ["SqliteStore"]

_TABLES: tuple[str, ...] = (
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


def _table_sql(table: str) -> str:
    return (
        f'CREATE TABLE IF NOT EXISTS "{table}"'
        " (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
    )


class _SqliteMap(RecordMap):
    """One domain table as a :class:`RecordMap` (keys to JSON blobs).

    Re-putting a key deletes then inserts so ``scan`` follows last-write
    order, mirroring the memory backends' recency refresh.
    """

    def __init__(self, path: str, table: str) -> None:
        self._path = path
        self._table = table

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, timeout=30.0)

    def _sync_get(self, key: str) -> Any | None:
        with self._connect() as connection:
            row = connection.execute(
                f'SELECT value FROM "{self._table}" WHERE key = ?', (key,)
            ).fetchone()
        if row is None:
            return None
        return decode_jsonable(json.loads(row[0]))

    def _sync_put(self, key: str, payload: str) -> None:
        with self._connect() as connection:
            connection.execute(f'DELETE FROM "{self._table}" WHERE key = ?', (key,))
            connection.execute(
                f'INSERT INTO "{self._table}" (key, value) VALUES (?, ?)',
                (key, payload),
            )
            connection.commit()

    def _sync_remove(self, key: str) -> bool:
        with self._connect() as connection:
            cursor = connection.execute(
                f'DELETE FROM "{self._table}" WHERE key = ?', (key,)
            )
            connection.commit()
            return cursor.rowcount > 0

    def _sync_scan(self) -> dict[str, Any]:
        with self._connect() as connection:
            rows = connection.execute(
                f'SELECT key, value FROM "{self._table}" ORDER BY rowid'
            ).fetchall()
        return {key: decode_jsonable(json.loads(value)) for key, value in rows}

    def _sync_reset(self) -> None:
        with self._connect() as connection:
            connection.execute(f'DELETE FROM "{self._table}"')
            connection.commit()

    async def get(self, key: str) -> Any | None:
        return await asyncio.to_thread(self._sync_get, key)

    async def put(self, key: str, value: Any) -> None:
        payload = json.dumps(
            encode_jsonable(value), separators=(",", ":"), sort_keys=True
        )
        await asyncio.to_thread(self._sync_put, key, payload)

    async def remove(self, key: str) -> bool:
        return await asyncio.to_thread(self._sync_remove, key)

    async def scan(self) -> dict[str, Any]:
        return await asyncio.to_thread(self._sync_scan)

    async def reset(self) -> None:
        await asyncio.to_thread(self._sync_reset)


class SqliteStore:
    """SQLite-backed store: fully durable, one file per session.

    ``path`` is the SQLite file (parent directories are created). Every
    domain defaults to its table in this file; pass a per-domain store
    to override one domain (mirrors ``createStore``'s per-domain
    providers). TTLs for the cache domains default to the memory
    backends' values.

    Example:
        >>> store = SqliteStore("/tmp/zapy-auth.db")
        >>> store.path
        '/tmp/zapy-auth.db'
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
        with sqlite3.connect(self.path, timeout=30.0) as connection:
            for table_name in _TABLES:
                connection.execute(_table_sql(table_name))
            connection.commit()
        lock = asyncio.Lock()

        def open_table(name: str) -> _SqliteMap:
            return _SqliteMap(self.path, name)

        self.auth: WaAuthStore = (
            auth if auth is not None else _AuthStore(open_table("auth"), lock)
        )
        self.signal: WaSignalStore = (
            signal if signal is not None else _SignalStore(open_table("signal"), lock)
        )
        self.pre_key: WaPreKeyStore = (
            pre_key
            if pre_key is not None
            else _PreKeyStore(open_table("pre_key"), lock)
        )
        self.session: WaSessionStore = (
            session
            if session is not None
            else _SessionStore(open_table("session"), lock)
        )
        self.identity: WaIdentityStore = (
            identity
            if identity is not None
            else _IdentityStore(open_table("identity"), lock)
        )
        self.sender_key: WaSenderKeyStore = (
            sender_key
            if sender_key is not None
            else _SenderKeyStore(open_table("sender_key"), lock)
        )
        self.app_state: WaAppStateStore = (
            app_state
            if app_state is not None
            else _AppStateStore(open_table("app_state"), lock)
        )
        self.messages: WaMessageStore = (
            messages
            if messages is not None
            else _MessageStore(open_table("messages"), lock)
        )
        self.threads: WaThreadStore = (
            threads
            if threads is not None
            else _ThreadStore(open_table("threads"), lock)
        )
        self.contacts: WaContactStore = (
            contacts
            if contacts is not None
            else _ContactStore(open_table("contacts"), lock)
        )
        self.privacy_token: WaPrivacyTokenStore = (
            privacy_token
            if privacy_token is not None
            else _PrivacyTokenStore(open_table("privacy_token"), lock)
        )
        self.retry: WaRetryStore = (
            retry
            if retry is not None
            else _RetryStore(open_table("retry"), retry_ttl_ms, lock)
        )
        self.group_metadata: WaGroupMetadataStore = (
            group_metadata
            if group_metadata is not None
            else _GroupMetadataStore(
                open_table("group_metadata"), group_metadata_ttl_ms, lock
            )
        )
        self.chat_metadata: WaChatMetadataStore = (
            chat_metadata
            if chat_metadata is not None
            else _ChatMetadataStore(
                open_table("chat_metadata"), chat_metadata_ttl_ms, lock
            )
        )
        self.device_list: WaDeviceListStore = (
            device_list
            if device_list is not None
            else _DeviceListStore(open_table("device_list"), device_list_ttl_ms, lock)
        )
        self.message_secret: WaMessageSecretStore = (
            message_secret
            if message_secret is not None
            else _MessageSecretStore(
                open_table("message_secret"), message_secret_ttl_ms, lock
            )
        )

    def to_backend(self) -> WaStoreBackend:
        """Adapt this store into a ``WaStoreBackend`` for ``create_store``.

        Example:
            >>> backend = SqliteStore("/tmp/zapy-be.db").to_backend()
            >>> "messages" in backend.stores and "retry" in backend.caches
            True
        """
        return to_wa_backend(self)

    async def clear(self) -> None:
        """Drop every record in every domain of this store.

        Example:
            >>> import asyncio
            >>> async def main() -> None:
            ...     await SqliteStore("/tmp/zapy-clear.db").clear()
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
