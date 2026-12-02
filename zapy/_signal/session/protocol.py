"""High-level Signal session orchestration (mirrors ``SignalProtocol.ts``).

Builds outgoing sessions from pre-key bundles, encrypts/decrypts ratchet
messages, and owns the per-address session mutation lock. Async only where
the stores are async; ratchet crypto itself is synchronous.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, replace
from typing import Any, TypeVar

from zapy._crypto.core.keys import to_serialized_pub_key
from zapy._infra.log import Logger, get_logger
from zapy._signal.session import (
    MAX_PREV_SESSIONS,
    ParsedPreKeySignalMessage,
    SignalAddress,
    SignalPreKeyBundle,
    SignalSessionRecord,
    signal_address_key,
)
from zapy._signal.session.encoding import encode_signal_session_snapshot
from zapy._signal.session.ratchet import (
    DecryptOutcome,
    NewSessionInfo,
    decrypt_msg,
    decrypt_msg_from_session,
    encrypt_msg,
)
from zapy._signal.session.serializer import (
    deserialize_msg,
    deserialize_pk_msg,
    require_pre_key,
    require_signed_pre_key,
)
from zapy._signal.session.session import (
    IncomingRatchetKeys,
    LocalIdentityContext,
    find_matching_session,
    generate_serialized_key_pair,
    initiate_session_incoming,
    initiate_session_outgoing,
    require_local_identity,
    to_serialized_key_pair,
)
from zapy._store.contracts.identity import WaIdentityStore
from zapy._store.contracts.pre_key import WaPreKeyStore
from zapy._store.contracts.session import WaSessionStore
from zapy._store.contracts.signal import WaSignalStore
from zapy._util.bytes import uint8_equal

T = TypeVar("T")


def _signal_address_lock_key(address: SignalAddress) -> str:
    return f"signal:{signal_address_key(address)}"


class _StoreLock:
    """Per-key async mutex chain (mirrors ``StoreLock`` run/runMany)."""

    def __init__(self) -> None:
        self._chains: dict[str, asyncio.Future[None]] = {}
        self._closed = False

    async def run(self, key: str, task: Callable[[], Awaitable[T]]) -> T:
        """Run ``task`` after the previous task queued under ``key``."""
        return await self._run_internal(key, task, True)

    async def run_many(
        self, keys: Sequence[str], task: Callable[[], Awaitable[T]]
    ) -> T:
        """Run ``task`` after the chains of every (deduped, sorted) key."""
        if self._closed:
            raise ValueError("store lock is closed")
        unique = sorted(set(keys))
        if len(unique) == 0:
            return await task()
        if len(unique) == 1:
            return await self._run_internal(unique[0], task, False)

        async def _acquire(index: int) -> T:
            if index >= len(unique):
                return await task()
            return await self._run_internal(
                unique[index], lambda: _acquire(index + 1), False
            )

        return await _acquire(0)

    async def _run_internal(
        self, key: str, task: Callable[[], Awaitable[T]], reject_when_closed: bool
    ) -> T:
        if self._closed and reject_when_closed:
            raise ValueError("store lock is closed")
        previous = self._chains.get(key)
        tracker: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self._chains[key] = tracker
        try:
            if previous is not None:
                await previous
            return await task()
        finally:
            if not tracker.done():
                tracker.set_result(None)
            if self._chains.get(key) is tracker:
                del self._chains[key]


@dataclass(frozen=True, slots=True)
class SignalProtocolStores:
    """Store quartet backing the Signal protocol orchestrator."""

    signal: WaSignalStore
    pre_key: WaPreKeyStore
    session: WaSessionStore
    identity: WaIdentityStore


@dataclass(frozen=True, slots=True)
class EncryptRequest:
    """One batched plaintext encryption request."""

    address: SignalAddress
    plaintext: bytes
    expected_identity: bytes | None = None


@dataclass(frozen=True, slots=True)
class EncryptResult:
    """Ratchet ciphertext plus its envelope kind and session base key."""

    type: str
    ciphertext: bytes
    base_key: bytes | None


@dataclass(frozen=True, slots=True)
class DecryptEnvelope:
    """Inbound ``msg``/``pkmsg`` envelope for ``decrypt_message``."""

    type: str
    ciphertext: bytes


@dataclass(frozen=True, slots=True)
class PreparedSession:
    """Computed outgoing session plus the identity it was built against."""

    session: SignalSessionRecord
    remote_identity: bytes
    reused_existing: bool


@dataclass(frozen=True, slots=True)
class PersistEntry:
    """One prepared outgoing session awaiting bulk persistence."""

    address: SignalAddress
    session: SignalSessionRecord
    remote_identity: bytes


@dataclass(frozen=True, slots=True)
class ResolvedEntry:
    """One persisted (or already stored) outgoing session."""

    address: SignalAddress
    session: SignalSessionRecord


@dataclass(frozen=True, slots=True)
class SkippedEntry:
    """One prepared session dropped on an identity conflict."""

    address: SignalAddress
    reason: str


@dataclass(frozen=True, slots=True)
class PersistResult:
    """Outcome of persisting a batch of prepared outgoing sessions."""

    resolved: tuple[ResolvedEntry, ...]
    skipped: tuple[SkippedEntry, ...]


@dataclass(frozen=True, slots=True)
class PrefetchedSession:
    """Caller-supplied session used when the store has none yet."""

    address: SignalAddress
    session: SignalSessionRecord


@dataclass(frozen=True, slots=True)
class _IdentityUpdate:
    address: SignalAddress
    identity_key: bytes


@dataclass(frozen=True, slots=True)
class _SessionUpdate:
    address: SignalAddress
    session: SignalSessionRecord


class SignalProtocol:
    """Session orchestrator: handshakes, ratchet encrypt/decrypt, address locks."""

    def __init__(
        self, stores: SignalProtocolStores, logger: Logger | None = None
    ) -> None:
        self._stores = stores
        self._logger = logger if logger is not None else get_logger("zapy.signal")
        self._session_mutation_lock = _StoreLock()

    async def load_local_identity(self) -> LocalIdentityContext:
        """Load the local registration identity once for batch session setup."""
        return await require_local_identity(self._stores.signal)

    async def establish_outgoing_session(
        self,
        address: SignalAddress,
        remote_bundle: SignalPreKeyBundle,
        *,
        reuse_existing: bool = False,
        known_absent: bool = False,
        local_identity: LocalIdentityContext | None = None,
    ) -> SignalSessionRecord:
        """Build an outgoing session, reusing a stored one when asked."""

        async def _task() -> SignalSessionRecord:
            if reuse_existing and not known_absent:
                existing: (
                    SignalSessionRecord | None
                ) = await self._stores.session.get_session(address)
                if existing is not None:
                    if not uint8_equal(
                        to_serialized_pub_key(remote_bundle.identity),
                        existing.remote.pub_key,
                    ):
                        raise ValueError("identity mismatch")
                    return existing
            local = (
                local_identity
                if local_identity is not None
                else await require_local_identity(self._stores.signal)
            )
            local_one_time_base = generate_serialized_key_pair()
            session = initiate_session_outgoing(
                local, remote_bundle, local_one_time_base
            )
            await self._stores.identity.set_remote_identity(
                address, session.remote.pub_key
            )
            await self._stores.session.set_session(address, session)
            return session

        return await self._session_mutation_lock.run(
            _signal_address_lock_key(address), _task
        )

    async def prepare_outgoing_session(
        self,
        address: SignalAddress,
        remote_bundle: SignalPreKeyBundle,
        *,
        reuse_existing: bool = False,
        known_absent: bool = False,
        local_identity: LocalIdentityContext | None = None,
    ) -> PreparedSession:
        """Compute an outgoing session under the lock without persisting."""

        async def _task() -> PreparedSession:
            if reuse_existing and not known_absent:
                existing: (
                    SignalSessionRecord | None
                ) = await self._stores.session.get_session(address)
                if existing is not None:
                    if not uint8_equal(
                        to_serialized_pub_key(remote_bundle.identity),
                        existing.remote.pub_key,
                    ):
                        raise ValueError("identity mismatch")
                    return PreparedSession(
                        session=existing,
                        remote_identity=existing.remote.pub_key,
                        reused_existing=True,
                    )
            local = (
                local_identity
                if local_identity is not None
                else await require_local_identity(self._stores.signal)
            )
            local_one_time_base = generate_serialized_key_pair()
            session = initiate_session_outgoing(
                local, remote_bundle, local_one_time_base
            )
            return PreparedSession(
                session=session,
                remote_identity=session.remote.pub_key,
                reused_existing=False,
            )

        return await self._session_mutation_lock.run(
            _signal_address_lock_key(address), _task
        )

    async def persist_outgoing_sessions_batch(
        self, entries: Sequence[PersistEntry]
    ) -> PersistResult:
        """Persist prepared sessions, deferring to fresher stored sessions."""
        if len(entries) == 0:
            return PersistResult(resolved=(), skipped=())
        lock_keys = [_signal_address_lock_key(entry.address) for entry in entries]

        async def _task() -> PersistResult:
            addresses = [entry.address for entry in entries]
            existing_sessions: Sequence[
                Any | None
            ] = await self._stores.session.get_sessions_batch(addresses)
            identity_updates: list[_IdentityUpdate] = []
            session_updates: list[_SessionUpdate] = []
            resolved: list[ResolvedEntry] = []
            skipped: list[SkippedEntry] = []
            for entry, existing in zip(entries, existing_sessions):
                if existing is not None:
                    if uint8_equal(existing.remote.pub_key, entry.remote_identity):
                        resolved.append(
                            ResolvedEntry(address=entry.address, session=existing)
                        )
                        continue
                    skipped.append(
                        SkippedEntry(address=entry.address, reason="identity-mismatch")
                    )
                    continue
                identity_updates.append(
                    _IdentityUpdate(
                        address=entry.address, identity_key=entry.remote_identity
                    )
                )
                session_updates.append(
                    _SessionUpdate(address=entry.address, session=entry.session)
                )
                resolved.append(
                    ResolvedEntry(address=entry.address, session=entry.session)
                )
            if identity_updates:
                await self._stores.identity.set_remote_identities(identity_updates)
            if session_updates:
                await self._stores.session.set_sessions_batch(session_updates)
            return PersistResult(resolved=tuple(resolved), skipped=tuple(skipped))

        return await self._session_mutation_lock.run_many(lock_keys, _task)

    async def encrypt_message(
        self,
        address: SignalAddress,
        plaintext: bytes | bytearray,
        expected_identity: bytes | bytearray | None = None,
    ) -> EncryptResult:
        """Encrypt ``plaintext``; ``pkmsg`` when it opens the session."""
        (encrypted,) = await self.encrypt_messages_batch(
            [
                EncryptRequest(
                    address=address,
                    plaintext=bytes(plaintext),
                    expected_identity=bytes(expected_identity)
                    if expected_identity is not None
                    else None,
                )
            ]
        )
        return encrypted

    async def encrypt_messages_batch(
        self,
        requests: Sequence[EncryptRequest],
        prefetched_sessions: Sequence[PrefetchedSession] | None = None,
    ) -> tuple[EncryptResult, ...]:
        """Batch variant of ``encrypt_message`` sharing per-address locks."""
        if len(requests) == 0:
            return ()
        lock_keys = sorted(
            {_signal_address_lock_key(request.address) for request in requests}
        )

        async def _task() -> tuple[EncryptResult, ...]:
            prefetched_by_address: dict[str, SignalSessionRecord] = {}
            if prefetched_sessions:
                for entry in prefetched_sessions:
                    prefetched_by_address[signal_address_key(entry.address)] = (
                        entry.session
                    )
            address_keys: list[str] = [""] * len(requests)
            seen_address_keys: set[str] = set()
            unique_address_keys: list[str] = []
            unique_addresses: list[SignalAddress] = []
            for index, request in enumerate(requests):
                address_key = signal_address_key(request.address)
                address_keys[index] = address_key
                if address_key in seen_address_keys:
                    continue
                seen_address_keys.add(address_key)
                unique_address_keys.append(address_key)
                unique_addresses.append(request.address)
            current_sessions: Sequence[
                Any | None
            ] = await self._stores.session.get_sessions_batch(unique_addresses)
            latest_session_by_address: dict[str, SignalSessionRecord] = {}
            for address_key, current in zip(unique_address_keys, current_sessions):
                if current is not None:
                    latest_session_by_address[address_key] = current
                    continue
                prefetched = prefetched_by_address.get(address_key)
                if prefetched is not None:
                    latest_session_by_address[address_key] = prefetched
            session_updates_by_address: dict[str, _SessionUpdate] = {}
            identity_updates_by_address: dict[str, _IdentityUpdate] = {}
            results: list[EncryptResult] = []
            for index, request in enumerate(requests):
                address = request.address
                address_key = address_keys[index]
                session = latest_session_by_address.get(address_key)
                if session is None:
                    raise ValueError("signal session not found")
                if request.expected_identity is not None and not uint8_equal(
                    to_serialized_pub_key(request.expected_identity),
                    session.remote.pub_key,
                ):
                    raise ValueError("identity mismatch")
                updated_session, encrypted = encrypt_msg(session, request.plaintext)
                latest_session_by_address[address_key] = updated_session
                session_updates_by_address[address_key] = _SessionUpdate(
                    address=address, session=updated_session
                )
                if not uint8_equal(
                    updated_session.remote.pub_key, session.remote.pub_key
                ):
                    identity_updates_by_address[address_key] = _IdentityUpdate(
                        address=address, identity_key=updated_session.remote.pub_key
                    )
                results.append(
                    EncryptResult(
                        type=encrypted.type,
                        ciphertext=encrypted.ciphertext,
                        base_key=updated_session.alice_base_key,
                    )
                )
            if identity_updates_by_address:
                await self._stores.identity.set_remote_identities(
                    list(identity_updates_by_address.values())
                )
            await self._stores.session.set_sessions_batch(
                list(session_updates_by_address.values())
            )
            return tuple(results)

        return await self._session_mutation_lock.run_many(lock_keys, _task)

    async def decrypt_message(
        self, address: SignalAddress, envelope: DecryptEnvelope
    ) -> bytes:
        """Decrypt a ``msg``/``pkmsg`` envelope, creating the session as needed."""

        async def _task() -> bytes:
            current_session = await self._stores.session.get_session(address)
            outcome: DecryptOutcome
            if envelope.type == "pkmsg":
                parsed_pk = deserialize_pk_msg(envelope.ciphertext)
                outcome = await self._decrypt_pk_msg(current_session, parsed_pk)
            else:
                parsed = deserialize_msg(envelope.ciphertext)

                def _on_prev_error(error: Exception, index: int) -> None:
                    self._logger.debug(
                        "signal decrypt fallback session failed",
                        {
                            "previousSessionIndex": index,
                            "message": str(error),
                        },
                    )

                outcome = decrypt_msg(current_session, parsed, _on_prev_error)
            next_remote_identity = (
                outcome.new_session_info.new_identity
                if outcome.new_session_info is not None
                and outcome.new_session_info.new_identity is not None
                else outcome.updated_session.remote.pub_key
            )
            identity_changed = current_session is None or not uint8_equal(
                current_session.remote.pub_key, next_remote_identity
            )
            if identity_changed:
                await self._stores.identity.set_remote_identity(
                    address, next_remote_identity
                )
            await self._stores.session.set_session(address, outcome.updated_session)
            return outcome.plaintext

        return await self._session_mutation_lock.run(
            _signal_address_lock_key(address), _task
        )

    async def _decrypt_pk_msg(
        self,
        current_session: SignalSessionRecord | None,
        parsed: ParsedPreKeySignalMessage,
    ) -> DecryptOutcome:
        matching_session = find_matching_session(
            current_session, parsed.session_base_key
        )
        if matching_session is not None:
            updated_session, plaintext = decrypt_msg_from_session(
                matching_session, parsed
            )
            return DecryptOutcome(
                updated_session=updated_session,
                plaintext=plaintext,
                new_session_info=None,
            )
        local = await require_local_identity(self._stores.signal)
        signed_pre_key = await require_signed_pre_key(
            self._stores.signal, parsed.local_signed_pre_key_id
        )
        one_time_pre_key = (
            await require_pre_key(self._stores.pre_key, parsed.local_one_time_key_id)
            if parsed.local_one_time_key_id is not None
            else None
        )
        incoming = initiate_session_incoming(
            local,
            parsed.remote,
            parsed.session_base_key,
            IncomingRatchetKeys(
                signed=to_serialized_key_pair(signed_pre_key.key_pair),
                ratchet=to_serialized_key_pair(signed_pre_key.key_pair),
                one_time=to_serialized_key_pair(one_time_pre_key.key_pair)
                if one_time_pre_key is not None
                else None,
            ),
        )
        new_identity = (
            incoming.remote.pub_key
            if current_session is None
            or not uint8_equal(incoming.remote.pub_key, current_session.remote.pub_key)
            else None
        )
        base_session = incoming
        if current_session is not None:
            base_session = replace(
                incoming,
                prev_sessions=(
                    encode_signal_session_snapshot(current_session),
                    *current_session.prev_sessions[: MAX_PREV_SESSIONS - 1],
                ),
            )
        updated_session, plaintext = decrypt_msg_from_session(base_session, parsed)
        if parsed.local_one_time_key_id is not None:
            await self._stores.pre_key.consume_pre_key_by_id(
                parsed.local_one_time_key_id
            )
        return DecryptOutcome(
            updated_session=updated_session,
            plaintext=plaintext,
            new_session_info=NewSessionInfo(
                new_identity=new_identity,
                base_session=base_session,
                used_pre_key=parsed.local_one_time_key_id,
            ),
        )


__all__ = [
    "DecryptEnvelope",
    "EncryptRequest",
    "EncryptResult",
    "PersistEntry",
    "PersistResult",
    "PrefetchedSession",
    "PreparedSession",
    "ResolvedEntry",
    "SignalProtocol",
    "SignalProtocolStores",
    "SkippedEntry",
]
