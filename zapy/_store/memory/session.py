"""In-memory session store backend (mirrors ``src/store/memory/session.store.ts``)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from zapy._protocol.defaults import HOST_DOMAIN
from zapy._store.contracts.session import WaSessionStore
from zapy._util.coercion import resolve_positive
from zapy._util.collections import set_bounded_map_entry

_DEFAULT_MAX_SESSIONS = 8_192


def signal_address_key(address: Any) -> str:
    """Key ``user|server|device`` for an address (mirrors ``signalAddressKey``)."""
    server = getattr(address, "server", None)
    if server is None:
        server = HOST_DOMAIN
    return f"{address.user}|{server}|{address.device}"


class WaSessionMemoryStore(WaSessionStore):
    """In-memory Signal sessions with a size bound and access/removal hooks."""

    def __init__(self, max_sessions: int | float | None = None) -> None:
        self._signal_sessions: dict[str, Any] = {}
        self._max_sessions = resolve_positive(
            max_sessions,
            _DEFAULT_MAX_SESSIONS,
            "WaSessionMemoryStoreOptions.maxSessions",
        )

    async def has_session(self, address: Any) -> bool:
        key = signal_address_key(address)
        if key not in self._signal_sessions:
            return False
        self.on_entry_access(key)
        return True

    async def has_sessions(self, addresses: Sequence[Any]) -> list[bool]:
        result = [False] * len(addresses)
        for index, address in enumerate(addresses):
            key = signal_address_key(address)
            found = key in self._signal_sessions
            if found:
                self.on_entry_access(key)
            result[index] = found
        return result

    async def get_session(self, address: Any) -> Any | None:
        key = signal_address_key(address)
        session = self._signal_sessions.get(key)
        if session is None:
            return None
        self.on_entry_access(key)
        return session

    async def get_sessions_batch(self, addresses: Sequence[Any]) -> list[Any | None]:
        result: list[Any | None] = [None] * len(addresses)
        for index, address in enumerate(addresses):
            key = signal_address_key(address)
            session = self._signal_sessions.get(key)
            if session is None:
                result[index] = None
            else:
                self.on_entry_access(key)
                result[index] = session
        return result

    async def set_session(self, address: Any, session: Any) -> None:
        key = signal_address_key(address)
        set_bounded_map_entry(
            self._signal_sessions, key, session, self._max_sessions, self._on_evict
        )
        self.on_entry_access(key)

    async def set_sessions_batch(self, entries: Sequence[Any]) -> None:
        for entry in entries:
            key = signal_address_key(entry.address)
            set_bounded_map_entry(
                self._signal_sessions,
                key,
                entry.session,
                self._max_sessions,
                self._on_evict,
            )
            self.on_entry_access(key)

    async def delete_session(self, address: Any) -> None:
        key = signal_address_key(address)
        if key in self._signal_sessions:
            del self._signal_sessions[key]
            self.on_entry_remove(key)

    async def clear(self) -> None:
        self._signal_sessions.clear()
        self.on_entries_clear()

    def on_entry_access(self, key: str) -> None:
        """Runs with the key of every read hit and write. No-op unless overridden."""

    def on_entry_remove(self, key: str) -> None:
        """Runs with the key of every deleted/evicted entry. No-op unless overridden."""

    def on_entries_clear(self) -> None:
        """Runs on clear. No-op unless overridden."""

    def _on_evict(self, key: str, _value: Any) -> None:
        self.on_entry_remove(key)
