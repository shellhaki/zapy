"""In-memory public store (``zapy.stores.MemoryStore``).

``MemoryStore`` wraps one in-memory backend per domain from
:mod:`zapy._store.memory`, so nothing survives process exit. It exposes
the same per-domain attributes as the durable backends (``SqliteStore``,
``JsonFileStore``), and drops into
:func:`zapy._store.create_store.create_store` via :meth:`to_backend`.

Example:
    >>> import asyncio
    >>> from zapy.stores.memory import MemoryStore
    >>> async def main() -> None:
    ...     store = MemoryStore()
    ...     await store.threads.clear()
    >>> asyncio.run(main())
"""

from __future__ import annotations

import asyncio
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
from zapy._store.contracts.retry import WaRetryRequesterStatus, WaRetryStore
from zapy._store.contracts.sender_key import WaSenderKeyStore
from zapy._store.contracts.session import WaSessionStore
from zapy._store.contracts.signal import WaSignalStore
from zapy._store.contracts.thread import WaThreadStore
from zapy._store.create_store import WaStoreBackend
from zapy._store.memory.appstate import (
    WaAppStateMemoryStore,
    WaAppStateMemoryStoreOptions,
)
from zapy._store.memory.auth import WaAuthMemoryStore
from zapy._store.memory.chat_metadata import (
    WaChatMetadataMemoryStore,
    WaChatMetadataMemoryStoreOptions,
)
from zapy._store.memory.contact import (
    WaContactMemoryStore,
    WaContactMemoryStoreOptions,
)
from zapy._store.memory.device_list import (
    WaDeviceListMemoryStore,
    WaDeviceListMemoryStoreOptions,
)
from zapy._store.memory.group_metadata import (
    WaGroupMetadataMemoryStore,
    WaGroupMetadataMemoryStoreOptions,
)
from zapy._store.memory.identity import WaIdentityMemoryStore
from zapy._store.memory.message import (
    WaMessageMemoryStore,
    WaMessageMemoryStoreOptions,
)
from zapy._store.memory.message_secret import WaMessageSecretMemoryStore
from zapy._store.memory.pre_key import WaPreKeyMemoryStore
from zapy._store.memory.privacy_token import WaPrivacyTokenMemoryStore
from zapy._store.memory.retry import WaRetryMemoryStore, WaRetryMemoryStoreOptions
from zapy._store.memory.sender_key import SenderKeyMemoryStore
from zapy._store.memory.session import WaSessionMemoryStore
from zapy._store.memory.signal import WaSignalMemoryStore
from zapy._store.memory.thread import (
    WaThreadMemoryStore,
    WaThreadMemoryStoreOptions,
)
from zapy.stores.base import to_wa_backend

__all__ = ["MemoryStore"]

_DEFAULT_TTL_MS = {
    "retry": 60 * 1000,
    "group_metadata": 5 * 60 * 1000,
    "chat_metadata": 30 * 60 * 1000,
    "device_list": 5 * 60 * 1000,
    "message_secret": 30 * 60 * 1000,
}


class _MemoryRetryStore(WaRetryStore):
    """Retry memory store returning the protocol's status dataclass.

    The in-memory backend returns plain dicts from
    ``get_outbound_requester_status``; the :class:`WaRetryStore` contract
    declares :class:`WaRetryRequesterStatus`, so this composition wrapper
    delegates everything and converts that one method, keeping the public
    surface consistent across all three backends.
    """

    def __init__(
        self, ttl_ms: int | float, options: WaRetryMemoryStoreOptions | None = None
    ) -> None:
        self._inner = WaRetryMemoryStore(ttl_ms, options)

    async def get_outbound_requester_status(
        self, message_id: str, requester_device_jid: str
    ) -> WaRetryRequesterStatus | None:
        status = await self._inner.get_outbound_requester_status(
            message_id, requester_device_jid
        )
        if status is None:
            return None
        return WaRetryRequesterStatus(
            eligible=bool(status["eligible"]),
            delivered=bool(status["delivered"]),
        )

    async def get_ttl_ms(self) -> int | None:
        return int(self._inner.get_ttl_ms())

    async def supports_raw_replay_payload(self) -> bool:
        return self._inner.supports_raw_replay_payload()

    async def destroy(self) -> None:
        await self._inner.destroy()

    async def upsert_outbound_message(self, record: Any) -> None:
        await self._inner.upsert_outbound_message(record)

    async def delete_outbound_message(self, message_id: str) -> int:
        return await self._inner.delete_outbound_message(message_id)

    async def get_outbound_message(self, message_id: str) -> Any | None:
        return await self._inner.get_outbound_message(message_id)

    async def update_outbound_message_state(
        self, message_id: str, state: Any, updated_at_ms: int, expires_at_ms: int
    ) -> None:
        await self._inner.update_outbound_message_state(
            message_id, state, updated_at_ms, expires_at_ms
        )

    async def mark_outbound_requester_delivered(
        self,
        message_id: str,
        requester_device_jid: str,
        updated_at_ms: int,
        expires_at_ms: int,
    ) -> None:
        await self._inner.mark_outbound_requester_delivered(
            message_id, requester_device_jid, updated_at_ms, expires_at_ms
        )

    async def increment_inbound_counter(
        self,
        message_id: str,
        requester_jid: str,
        updated_at_ms: int,
        expires_at_ms: int,
    ) -> int:
        return await self._inner.increment_inbound_counter(
            message_id, requester_jid, updated_at_ms, expires_at_ms
        )

    async def cleanup_expired(self, now_ms: int) -> int:
        return await self._inner.cleanup_expired(now_ms)

    async def clear(self) -> None:
        await self._inner.clear()


class MemoryStore:
    """In-memory store: one memory backend per domain, nothing persisted.

    Every domain defaults to its :mod:`zapy._store.memory` backend; pass a
    per-domain store to override one domain (mirrors ``createStore``'s
    per-domain providers).

    Example:
        >>> store = MemoryStore()
        >>> backend = store.to_backend()
        >>> sorted(backend.stores.keys())[:2]
        ['app_state', 'auth']
    """

    def __init__(
        self,
        *,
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
        self.auth: WaAuthStore = auth if auth is not None else WaAuthMemoryStore()
        self.signal: WaSignalStore = (
            signal if signal is not None else WaSignalMemoryStore()
        )
        self.pre_key: WaPreKeyStore = (
            pre_key if pre_key is not None else WaPreKeyMemoryStore()
        )
        self.session: WaSessionStore = (
            session if session is not None else WaSessionMemoryStore()
        )
        self.identity: WaIdentityStore = (
            identity if identity is not None else WaIdentityMemoryStore()
        )
        self.sender_key: WaSenderKeyStore = (
            sender_key if sender_key is not None else SenderKeyMemoryStore()
        )
        self.app_state: WaAppStateStore = (
            app_state
            if app_state is not None
            else WaAppStateMemoryStore(None, WaAppStateMemoryStoreOptions())
        )
        self.messages: WaMessageStore = (
            messages
            if messages is not None
            else WaMessageMemoryStore(WaMessageMemoryStoreOptions())
        )
        self.threads: WaThreadStore = (
            threads
            if threads is not None
            else WaThreadMemoryStore(WaThreadMemoryStoreOptions())
        )
        self.contacts: WaContactStore = (
            contacts
            if contacts is not None
            else WaContactMemoryStore(WaContactMemoryStoreOptions())
        )
        self.privacy_token: WaPrivacyTokenStore = (
            privacy_token if privacy_token is not None else WaPrivacyTokenMemoryStore()
        )
        self.retry: WaRetryStore = (
            retry
            if retry is not None
            else _MemoryRetryStore(
                _DEFAULT_TTL_MS["retry"], WaRetryMemoryStoreOptions()
            )
        )
        self.group_metadata: WaGroupMetadataStore = (
            group_metadata
            if group_metadata is not None
            else WaGroupMetadataMemoryStore(
                _DEFAULT_TTL_MS["group_metadata"],
                WaGroupMetadataMemoryStoreOptions(),
            )
        )
        self.chat_metadata: WaChatMetadataStore = (
            chat_metadata
            if chat_metadata is not None
            else WaChatMetadataMemoryStore(
                _DEFAULT_TTL_MS["chat_metadata"],
                WaChatMetadataMemoryStoreOptions(),
            )
        )
        self.device_list: WaDeviceListStore = (
            device_list
            if device_list is not None
            else WaDeviceListMemoryStore(
                _DEFAULT_TTL_MS["device_list"],
                WaDeviceListMemoryStoreOptions(),
            )
        )
        self.message_secret: WaMessageSecretStore = (
            message_secret
            if message_secret is not None
            else WaMessageSecretMemoryStore(_DEFAULT_TTL_MS["message_secret"])
        )

    def to_backend(self) -> WaStoreBackend:
        """Adapt this store into a ``WaStoreBackend`` for ``create_store``.

        Example:
            >>> store = MemoryStore()
            >>> backend = store.to_backend()
            >>> "auth" in backend.stores and "retry" in backend.caches
            True
        """
        return to_wa_backend(self)

    async def clear(self) -> None:
        """Drop every record in every domain of this store.

        Example:
            >>> import asyncio
            >>> async def main() -> None:
            ...     await MemoryStore().clear()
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
        return f"{type(self).__name__}()"
