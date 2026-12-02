"""Store factory (mirrors ``src/store/createStore.ts``).

Builds a :class:`WaStore` from the configured providers/backends. Each call
to :meth:`WaStore.session` returns a cached, lock-wrapped per-domain store
bundle for that session. Cache domains default to bounded memory with the
TTLs in ``memory.cache_ttl_ms``.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, cast

from zapy._infra.log import Logger
from zapy._store.cache import (
    IdleExpiry,
    IdleSweepClock,
    destroy_if_supported,
    resolve_idle_sweep_period_ms,
)
from zapy._store.cache.identity import with_identity_cache
from zapy._store.cache.privacy_token import with_privacy_token_cache
from zapy._store.cache.sender_key import with_sender_key_cache
from zapy._store.cache.session import with_session_cache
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
from zapy._store.locks import (
    WaAppStateLock,
    WaAuthLock,
    WaContactLock,
    WaDeviceListLock,
    WaGroupMetadataLock,
    WaIdentityLock,
    WaMessageLock,
    WaMessageSecretLock,
    WaPreKeyLock,
    WaPrivacyTokenLock,
    WaRetryLock,
    WaSenderKeyLock,
    WaSessionLock,
    WaSignalLock,
    WaThreadLock,
)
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
from zapy._store.noop import (
    NOOP_CHAT_METADATA_STORE,
    NOOP_CONTACT_STORE,
    NOOP_DEVICE_LIST_STORE,
    NOOP_GROUP_METADATA_STORE,
    NOOP_MESSAGE_SECRET_STORE,
    NOOP_MESSAGE_STORE,
    NOOP_RETRY_STORE,
    NOOP_THREAD_STORE,
)
from zapy._util.coercion import resolve_positive

_DEFAULT_CACHE_TTLS_MS = {
    "retry": 60 * 1000,
    "group_metadata": 5 * 60 * 1000,
    "chat_metadata": 30 * 60 * 1000,
    "device_list": 5 * 60 * 1000,
    "message_secret": 30 * 60 * 1000,
}

_REQUIRED_PROVIDER_DOMAINS = (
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

_CACHE_LAYER_DOMAINS = ("session", "identity", "sender_key", "privacy_token")

_CACHE_LAYER_TTL_KEYS = {
    "session": "sessionMs",
    "identity": "identityMs",
    "sender_key": "senderKeyMs",
    "privacy_token": "privacyTokenMs",
}

_CACHE_LAYER_LIMIT_KEYS = {
    "session": "session",
    "identity": "identity",
    "sender_key": "senderKey",
    "privacy_token": "privacyToken",
}

_MIN_CACHE_LAYER_TTL_MS = 1_000
_MAX_SAFE_INTEGER = 2**53 - 1


@dataclass(frozen=True, slots=True)
class WaStoreMemoryLimitSelection:
    """Per-domain entry caps for the built-in ``'memory'`` providers."""

    app_state_sync_keys: int | None = None
    app_state_collection_entries: int | None = None
    signal_pre_keys: int | None = None
    signal_sessions: int | None = None
    signal_remote_identities: int | None = None
    sender_keys: int | None = None
    sender_distributions: int | None = None
    group_metadata_groups: int | None = None
    chat_metadata_chats: int | None = None
    device_list_users: int | None = None
    messages: int | None = None
    message_secrets: int | None = None
    retry_outbound_messages: int | None = None
    retry_inbound_counters: int | None = None
    threads: int | None = None
    contacts: int | None = None
    privacy_tokens: int | None = None


@dataclass(frozen=True, slots=True)
class WaMemoryCacheTtlMs:
    """TTLs for the bounded in-memory cache domains."""

    retry_ms: int | float | None = None
    group_metadata_ms: int | float | None = None
    chat_metadata_ms: int | float | None = None
    device_list_ms: int | float | None = None
    message_secret_ms: int | float | None = None


@dataclass(frozen=True, slots=True)
class WaStoreMemoryOptions:
    """Tuning for the built-in ``'memory'`` providers."""

    limits: WaStoreMemoryLimitSelection | None = None
    cache_ttl_ms: WaMemoryCacheTtlMs | None = None


@dataclass(frozen=True, slots=True)
class WaCacheLayerOptions:
    """Opt-in L1 read cache in front of a persistent backend.

    Only the four signal-adjacent domains are exposed. ``limits`` keys are
    ``session``/``identity``/``senderKey``/``privacyToken``; ``ttl_ms`` keys
    are ``sessionMs``/``identityMs``/``senderKeyMs``/``privacyTokenMs``.
    """

    session: bool = False
    identity: bool = False
    sender_key: bool = False
    privacy_token: bool = False
    limits: Mapping[str, int | float | None] | None = None
    ttl_ms: Mapping[str, int | float | None] | None = None


@dataclass(frozen=True, slots=True)
class WaStoreBackend:
    """One named backend: one factory per domain it implements."""

    stores: Mapping[str, Callable[[str], Any]] = field(default_factory=dict)
    caches: Mapping[str, Callable[[str], Any]] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class WaCreateStoreOptions:
    """Options for :func:`create_store`."""

    backends: Mapping[str, WaStoreBackend] | None = None
    providers: Mapping[str, str] | None = None
    cache_providers: Mapping[str, str] | None = None
    cache_layer: WaCacheLayerOptions | None = None
    memory: WaStoreMemoryOptions | None = None
    logger: Logger | None = None


class WaStoreSession:
    """Lock-wrapped per-domain store bundle for one session."""

    def __init__(
        self,
        *,
        auth: WaAuthStore,
        signal: WaSignalStore,
        pre_key: WaPreKeyStore,
        session: WaSessionStore,
        identity: WaIdentityStore,
        sender_key: WaSenderKeyStore,
        app_state: WaAppStateStore,
        messages: WaMessageStore,
        threads: WaThreadStore,
        contacts: WaContactStore,
        privacy_token: WaPrivacyTokenStore,
        caches: dict[str, Any],
        destroy_caches: Callable[[], Awaitable[None]],
        destroy: Callable[[], Awaitable[None]],
    ) -> None:
        self.auth = auth
        self.signal = signal
        self.pre_key = pre_key
        self.session = session
        self.identity = identity
        self.sender_key = sender_key
        self.app_state = app_state
        self.messages = messages
        self.threads = threads
        self.contacts = contacts
        self.privacy_token = privacy_token
        self._caches = caches
        self._destroy_caches_impl = destroy_caches
        self._destroy_impl = destroy

    @property
    def retry(self) -> WaRetryStore:
        """Outbound retry/replay state (swapped fresh by ``destroy_caches``)."""
        return cast(WaRetryStore, self._caches["retry"])

    @property
    def group_metadata(self) -> WaGroupMetadataStore:
        """Cached group metadata (swapped fresh by ``destroy_caches``)."""
        return cast(WaGroupMetadataStore, self._caches["group_metadata"])

    @property
    def chat_metadata(self) -> WaChatMetadataStore:
        """Cached per-chat state (swapped fresh by ``destroy_caches``)."""
        return cast(WaChatMetadataStore, self._caches["chat_metadata"])

    @property
    def device_list(self) -> WaDeviceListStore:
        """Cached device lists (swapped fresh by ``destroy_caches``)."""
        return cast(WaDeviceListStore, self._caches["device_list"])

    @property
    def message_secret(self) -> WaMessageSecretStore:
        """Cached message secrets (swapped fresh by ``destroy_caches``)."""
        return cast(WaMessageSecretStore, self._caches["message_secret"])

    def destroy_caches(self) -> Awaitable[None]:
        """Tear down the caches and swap fresh ones into this bundle."""
        return self._destroy_caches_impl()

    def destroy(self) -> Awaitable[None]:
        """Final teardown of every domain store in this bundle."""
        return self._destroy_impl()


def _is_safe_integer(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return abs(value) <= _MAX_SAFE_INTEGER
    return (
        isinstance(value, float)
        and value.is_integer()
        and abs(value) <= _MAX_SAFE_INTEGER
    )


def _uses_backend(provider: str | None) -> bool:
    return bool(provider) and provider != "memory" and provider != "none"


def _resolve_cache_layer_expiry(
    cache_layer: WaCacheLayerOptions,
    providers: Mapping[str, str],
    store_logger: Logger | None,
) -> dict[str, IdleExpiry]:
    ttls: list[tuple[str, int | float]] = []
    for domain in _CACHE_LAYER_DOMAINS:
        key = _CACHE_LAYER_TTL_KEYS[domain]
        ttl_ms = (cache_layer.ttl_ms or {}).get(key)
        if ttl_ms is None:
            continue
        if not _is_safe_integer(ttl_ms) or ttl_ms < _MIN_CACHE_LAYER_TTL_MS:
            raise ValueError(
                f"cacheLayer.ttlMs.{key} must be a safe integer"
                f" >= {_MIN_CACHE_LAYER_TTL_MS}"
            )
        if getattr(cache_layer, domain) and _uses_backend(providers.get(domain)):
            ttls.append((domain, ttl_ms))
            continue
        if store_logger is not None:
            store_logger.warn(
                "cacheLayer ttl ignored: domain has no L1",
                {
                    "domain": domain,
                    "cached": bool(getattr(cache_layer, domain)),
                    "provider": providers.get(domain, "memory"),
                },
            )
    expiry: dict[str, IdleExpiry] = {}
    if not ttls:
        return expiry
    clock = IdleSweepClock(resolve_idle_sweep_period_ms([ttl for _, ttl in ttls]))
    for domain, ttl_ms in ttls:
        expiry[domain] = IdleExpiry(clock=clock, ttl_ms=ttl_ms)
    return expiry


def _resolve_store(
    session_id: str,
    backends: Mapping[str, WaStoreBackend],
    provider: str | None,
    domain: str,
    kind: Literal["stores", "caches"],
    fallback: Callable[[], Any],
) -> Any:
    if not provider or provider == "memory" or provider == "none":
        return fallback()
    backend = backends.get(provider)
    if backend is None:
        raise ValueError(f"unknown backend '{provider}' for {domain}")
    factories = backend.stores if kind == "stores" else backend.caches
    factory = factories.get(domain)
    if factory is None:
        raise ValueError(f"backend '{provider}' does not provide {kind}.{domain}")
    return factory(session_id)


class WaStore:
    """Lock-wrapped per-session store bundles built from providers/backends."""

    def __init__(self, options: WaCreateStoreOptions | None = None) -> None:
        resolved = options if options is not None else WaCreateStoreOptions()
        backends = dict(resolved.backends or {})
        providers = dict(resolved.providers or {})
        self._backends = backends
        self._providers = providers
        self._cache_providers = dict(resolved.cache_providers or {})
        self._cache_layer = resolved.cache_layer or WaCacheLayerOptions()
        self._memory = resolved.memory or WaStoreMemoryOptions()
        self._store_logger = resolved.logger
        self._memory_logger = (
            resolved.logger.child({"scope": "store", "provider": "memory"})
            if resolved.logger is not None
            else None
        )

        if backends:
            missing = [
                domain
                for domain in _REQUIRED_PROVIDER_DOMAINS
                if providers.get(domain) is None
            ]
            if missing:
                names = ", ".join(f"providers.{domain}" for domain in missing)
                raise ValueError(
                    "createStore: when backends is set, every persistence domain"
                    f" must be assigned explicitly via providers. Missing: {names}."
                    " Pass a backend name (e.g. 'sqlite') to persist, or 'memory'"
                    " to use the in-tree memory provider. For the mailbox domains"
                    " (messages/threads/contacts) 'none' skips the domain entirely;"
                    " for the other domains 'none' falls back to memory. Cache"
                    " providers (retry/groupMetadata/deviceList/messageSecret)"
                    " stay opt-in and default to memory."
                )
        ttl_ms = self._memory.cache_ttl_ms or WaMemoryCacheTtlMs()
        self._cache_ttls = {
            "retry": resolve_positive(
                ttl_ms.retry_ms,
                _DEFAULT_CACHE_TTLS_MS["retry"],
                "memory.cacheTtlMs.retryMs",
            ),
            "group_metadata": resolve_positive(
                ttl_ms.group_metadata_ms,
                _DEFAULT_CACHE_TTLS_MS["group_metadata"],
                "memory.cacheTtlMs.groupMetadataMs",
            ),
            "chat_metadata": resolve_positive(
                ttl_ms.chat_metadata_ms,
                _DEFAULT_CACHE_TTLS_MS["chat_metadata"],
                "memory.cacheTtlMs.chatMetadataMs",
            ),
            "device_list": resolve_positive(
                ttl_ms.device_list_ms,
                _DEFAULT_CACHE_TTLS_MS["device_list"],
                "memory.cacheTtlMs.deviceListMs",
            ),
            "message_secret": resolve_positive(
                ttl_ms.message_secret_ms,
                _DEFAULT_CACHE_TTLS_MS["message_secret"],
                "memory.cacheTtlMs.messageSecretMs",
            ),
        }
        self._cache_layer_expiry = _resolve_cache_layer_expiry(
            self._cache_layer, providers, self._store_logger
        )
        self._sessions: dict[str, WaStoreSession] = {}
        self._pending_destroys: set[asyncio.Task[None]] = set()
        self._destroyed = False

    def session(self, session_id: str) -> WaStoreSession:
        """Return the lock-wrapped per-domain bundle for ``session_id``."""
        if self._destroyed:
            raise ValueError("store has been destroyed")
        sid = session_id.strip()
        if not sid:
            raise ValueError("sessionId must be a non-empty string")
        cached = self._sessions.get(sid)
        if cached is not None:
            return cached

        providers = self._providers
        cache_providers = self._cache_providers
        limits = self._memory.limits or WaStoreMemoryLimitSelection()
        memory_logger = self._memory_logger

        def _domain_logger(domain: str) -> Logger | None:
            if memory_logger is None:
                return None
            return memory_logger.child({"domain": domain, "session_id": sid})

        def _secret_logger() -> logging.Logger | None:
            # WaMessageSecretMemoryStore logs through the stdlib logger.
            if self._store_logger is None:
                return None
            return logging.getLogger("zapy.store.message_secret")

        raw_auth = _resolve_store(
            sid,
            self._backends,
            providers.get("auth", "memory"),
            "auth",
            "stores",
            WaAuthMemoryStore,
        )
        raw_signal = _resolve_store(
            sid,
            self._backends,
            providers.get("signal", "memory"),
            "signal",
            "stores",
            WaSignalMemoryStore,
        )
        raw_pre_key = _resolve_store(
            sid,
            self._backends,
            providers.get("pre_key", "memory"),
            "pre_key",
            "stores",
            lambda: WaPreKeyMemoryStore(max_pre_keys=limits.signal_pre_keys),
        )
        raw_session = _resolve_store(
            sid,
            self._backends,
            providers.get("session", "memory"),
            "session",
            "stores",
            lambda: WaSessionMemoryStore(max_sessions=limits.signal_sessions),
        )
        raw_identity = _resolve_store(
            sid,
            self._backends,
            providers.get("identity", "memory"),
            "identity",
            "stores",
            lambda: WaIdentityMemoryStore(
                max_remote_identities=limits.signal_remote_identities
            ),
        )
        raw_sender_key = _resolve_store(
            sid,
            self._backends,
            providers.get("sender_key", "memory"),
            "sender_key",
            "stores",
            lambda: SenderKeyMemoryStore(
                max_sender_keys=limits.sender_keys,
                max_sender_distributions=limits.sender_distributions,
            ),
        )
        raw_app_state = _resolve_store(
            sid,
            self._backends,
            providers.get("app_state", "memory"),
            "app_state",
            "stores",
            lambda: WaAppStateMemoryStore(
                None,
                WaAppStateMemoryStoreOptions(
                    max_sync_keys=limits.app_state_sync_keys,
                    max_collection_entries=limits.app_state_collection_entries,
                ),
            ),
        )
        raw_messages = _resolve_store(
            sid,
            self._backends,
            providers.get("messages", "none"),
            "messages",
            "stores",
            lambda: (
                WaMessageMemoryStore(
                    WaMessageMemoryStoreOptions(max_messages=limits.messages)
                )
                if providers.get("messages") == "memory"
                else NOOP_MESSAGE_STORE
            ),
        )
        raw_threads = _resolve_store(
            sid,
            self._backends,
            providers.get("threads", "none"),
            "threads",
            "stores",
            lambda: (
                WaThreadMemoryStore(
                    WaThreadMemoryStoreOptions(max_threads=limits.threads)
                )
                if providers.get("threads") == "memory"
                else NOOP_THREAD_STORE
            ),
        )
        raw_contacts = _resolve_store(
            sid,
            self._backends,
            providers.get("contacts", "none"),
            "contacts",
            "stores",
            lambda: (
                WaContactMemoryStore(
                    WaContactMemoryStoreOptions(max_contacts=limits.contacts)
                )
                if providers.get("contacts") == "memory"
                else NOOP_CONTACT_STORE
            ),
        )
        raw_privacy_token = _resolve_store(
            sid,
            self._backends,
            providers.get("privacy_token", "memory"),
            "privacy_token",
            "stores",
            lambda: WaPrivacyTokenMemoryStore(max_entries=limits.privacy_tokens),
        )

        def _build_caches() -> dict[str, Any]:
            return {
                "retry": WaRetryLock(
                    _resolve_store(
                        sid,
                        self._backends,
                        cache_providers.get("retry", "memory"),
                        "retry",
                        "caches",
                        lambda: (
                            WaRetryMemoryStore(
                                self._cache_ttls["retry"],
                                WaRetryMemoryStoreOptions(
                                    max_outbound_messages=(
                                        limits.retry_outbound_messages
                                    ),
                                    max_inbound_counters=(
                                        limits.retry_inbound_counters
                                    ),
                                    logger=_domain_logger("retry"),
                                ),
                            )
                            if cache_providers.get("retry", "memory") == "memory"
                            else NOOP_RETRY_STORE
                        ),
                    )
                ),
                "group_metadata": WaGroupMetadataLock(
                    _resolve_store(
                        sid,
                        self._backends,
                        cache_providers.get("group_metadata", "memory"),
                        "group_metadata",
                        "caches",
                        lambda: (
                            WaGroupMetadataMemoryStore(
                                self._cache_ttls["group_metadata"],
                                WaGroupMetadataMemoryStoreOptions(
                                    max_groups=limits.group_metadata_groups,
                                    logger=_domain_logger("group_metadata"),
                                ),
                            )
                            if cache_providers.get("group_metadata", "memory")
                            == "memory"
                            else NOOP_GROUP_METADATA_STORE
                        ),
                    )
                ),
                "chat_metadata": _resolve_store(
                    sid,
                    self._backends,
                    cache_providers.get("chat_metadata", "memory"),
                    "chat_metadata",
                    "caches",
                    lambda: (
                        WaChatMetadataMemoryStore(
                            self._cache_ttls["chat_metadata"],
                            WaChatMetadataMemoryStoreOptions(
                                max_chats=limits.chat_metadata_chats,
                                logger=_domain_logger("chat_metadata"),
                            ),
                        )
                        if cache_providers.get("chat_metadata", "memory") == "memory"
                        else NOOP_CHAT_METADATA_STORE
                    ),
                ),
                "device_list": WaDeviceListLock(
                    _resolve_store(
                        sid,
                        self._backends,
                        cache_providers.get("device_list", "memory"),
                        "device_list",
                        "caches",
                        lambda: (
                            WaDeviceListMemoryStore(
                                self._cache_ttls["device_list"],
                                WaDeviceListMemoryStoreOptions(
                                    max_users=limits.device_list_users,
                                    logger=_domain_logger("device_list"),
                                ),
                            )
                            if cache_providers.get("device_list", "memory") == "memory"
                            else NOOP_DEVICE_LIST_STORE
                        ),
                    )
                ),
                "message_secret": WaMessageSecretLock(
                    _resolve_store(
                        sid,
                        self._backends,
                        cache_providers.get("message_secret", "memory"),
                        "message_secret",
                        "caches",
                        lambda: (
                            WaMessageSecretMemoryStore(
                                self._cache_ttls["message_secret"],
                                max_secrets=limits.message_secrets,
                                logger=_secret_logger(),
                            )
                            if cache_providers.get("message_secret", "memory")
                            == "memory"
                            else NOOP_MESSAGE_SECRET_STORE
                        ),
                    )
                ),
            }

        caches = _build_caches()
        cache_limits = self._cache_layer.limits or {}
        cache_expiry = self._cache_layer_expiry

        def _layered(domain: str, raw: Any, wrapper: Callable[..., Any]) -> Any:
            if getattr(self._cache_layer, domain) and _uses_backend(
                providers.get(domain)
            ):
                return wrapper(
                    raw,
                    cache_limits.get(_CACHE_LAYER_LIMIT_KEYS[domain]),
                    cache_expiry.get(domain),
                )
            return raw

        auth_store = WaAuthLock(raw_auth)
        signal_store = WaSignalLock(raw_signal)
        pre_key_store = WaPreKeyLock(raw_pre_key)
        session_store = WaSessionLock(
            _layered("session", raw_session, with_session_cache)
        )
        identity_store = WaIdentityLock(
            _layered("identity", raw_identity, with_identity_cache)
        )
        sender_key_store = WaSenderKeyLock(
            _layered("sender_key", raw_sender_key, with_sender_key_cache)
        )
        app_state_store = WaAppStateLock(raw_app_state)
        message_store = WaMessageLock(raw_messages)
        thread_store = WaThreadLock(raw_threads)
        contact_store = WaContactLock(raw_contacts)
        privacy_token_store = WaPrivacyTokenLock(
            _layered("privacy_token", raw_privacy_token, with_privacy_token_cache)
        )

        state = {"destroyed": False}
        cache_lock = asyncio.Lock()
        destroy_task: asyncio.Task[None] | None = None
        store_logger = self._store_logger

        async def _teardown_caches(target: dict[str, Any]) -> int:
            stores = [
                target["retry"],
                target["group_metadata"],
                target["chat_metadata"],
                target["device_list"],
                target["message_secret"],
            ]
            cleared = await asyncio.gather(
                *(store.clear() for store in stores), return_exceptions=True
            )
            destroyed = await asyncio.gather(
                *(destroy_if_supported(store) for store in stores),
                return_exceptions=True,
            )
            failures = [
                result
                for result in list(cleared) + list(destroyed)
                if isinstance(result, BaseException)
            ]
            if failures and store_logger is not None:
                store_logger.warn(
                    "cache teardown had failures",
                    {
                        "session_id": sid,
                        "dropped_count": len(failures),
                        "total_expected": len(cleared) + len(destroyed),
                        "sample": str(failures[0]),
                    },
                )
            return len(failures)

        async def _reset_caches() -> None:
            async with cache_lock:
                if state["destroyed"]:
                    return
                failure_count = await _teardown_caches(caches)
                caches.clear()
                caches.update(_build_caches())
                if failure_count:
                    raise ValueError(
                        f"cache reset finished with {failure_count} teardown"
                        " failure(s); fresh caches are in place but old"
                        " persistent entries may remain"
                    )

        async def _destroy_persistent() -> None:
            results = await asyncio.gather(
                *(
                    destroy_if_supported(store)
                    for store in [
                        auth_store,
                        signal_store,
                        pre_key_store,
                        session_store,
                        identity_store,
                        sender_key_store,
                        app_state_store,
                        message_store,
                        thread_store,
                        contact_store,
                        privacy_token_store,
                    ]
                ),
                return_exceptions=True,
            )
            failures = [r for r in results if isinstance(r, BaseException)]
            if failures and store_logger is not None:
                store_logger.warn(
                    "persistent store teardown had failures",
                    {
                        "session_id": sid,
                        "dropped_count": len(failures),
                        "total_expected": len(results),
                        "sample": str(failures[0]),
                    },
                )

        def _destroy_caches() -> asyncio.Task[None]:
            return asyncio.get_running_loop().create_task(_reset_caches())

        async def _destroy_internal() -> None:
            async with cache_lock:
                await _teardown_caches(caches)
            await _destroy_persistent()

        def _destroy() -> asyncio.Task[None]:
            nonlocal destroy_task
            # Synchronous prefix (mirrors destroyInternal running sync to its
            # first await): the id is released at call time so a concurrent
            # session() builds a fresh bundle instead of returning this one.
            state["destroyed"] = True
            if self._sessions.get(sid) is store_session:
                del self._sessions[sid]
            if destroy_task is None:
                task = asyncio.get_running_loop().create_task(_destroy_internal())
                destroy_task = task
                self._pending_destroys.add(task)
                task.add_done_callback(self._pending_destroys.discard)
            return destroy_task

        store_session = WaStoreSession(
            auth=auth_store,
            signal=signal_store,
            pre_key=pre_key_store,
            session=session_store,
            identity=identity_store,
            sender_key=sender_key_store,
            app_state=app_state_store,
            messages=message_store,
            threads=thread_store,
            contacts=contact_store,
            privacy_token=privacy_token_store,
            caches=caches,
            destroy_caches=_destroy_caches,
            destroy=_destroy,
        )
        self._sessions[sid] = store_session
        return store_session

    async def destroy_caches(self) -> None:
        """Run :meth:`WaStoreSession.destroy_caches` on every live session."""
        await asyncio.gather(
            *(session.destroy_caches() for session in list(self._sessions.values()))
        )

    async def destroy(self) -> None:
        """Destroy every live session bundle and the registered backends."""
        if self._destroyed:
            return
        self._destroyed = True
        live = list(self._sessions.values())
        self._sessions.clear()
        for session in live:
            await session.destroy()
        for pending in list(self._pending_destroys):
            await pending
        seen: set[int] = set()
        for backend in self._backends.values():
            if id(backend) in seen:
                continue
            seen.add(id(backend))
            await destroy_if_supported(backend)


def create_store(options: WaCreateStoreOptions | None = None) -> WaStore:
    """Build a :class:`WaStore` from the configured providers/backends.

    With no options every domain falls back to memory (mailbox domains to
    ``'none'``). With ``backends`` set, every persistence domain must be
    assigned explicitly in ``providers``.
    """
    return WaStore(options)
