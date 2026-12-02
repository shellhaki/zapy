"""Signal session resolution with identity checks (mirrors ``resolver.ts``).

Ensures one session per device JID, fetching missing pre-key bundles and
deduplicating concurrent fetches for the same address. Async only where the
stores and sync APIs are async.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar

from zapy._crypto.core.keys import to_serialized_pub_key
from zapy._infra.log import Logger, get_logger
from zapy._signal.session import (
    SignalAddress,
    SignalPreKeyBundle,
    SignalSessionRecord,
    normalize_device_jid,
    parse_signal_address_from_jid,
    signal_address_key,
)
from zapy._signal.session.protocol import (
    PersistEntry,
    PersistResult,
    PreparedSession,
)
from zapy._signal.session.session import LocalIdentityContext
from zapy._util.bytes import bytes_to_hex, uint8_equal

T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class SignalResolvedSessionTarget:
    """One JID whose session is now available (mirrors the TS interface)."""

    jid: str
    address: SignalAddress
    session: SignalSessionRecord


@dataclass(frozen=True, slots=True)
class KeyBundleFetchTarget:
    """Single-JID key-bundle fetch target (``jid`` plus ``reasonIdentity``)."""

    jid: str
    reason_identity: bool = False


@dataclass(frozen=True, slots=True)
class FetchedKeyBundle:
    """One fetched pre-key bundle with the JID it was fetched for."""

    jid: str
    bundle: SignalPreKeyBundle


@dataclass(frozen=True, slots=True)
class KeyBundleResult:
    """One batched fetch entry: a bundle on success, error text otherwise."""

    jid: str
    bundle: SignalPreKeyBundle | None = None
    error_code: str | None = None
    error_text: str | None = None


class SignalProtocolLike(Protocol):
    """Structural subset of ``SignalProtocol`` used by the resolver."""

    async def establish_outgoing_session(
        self,
        address: SignalAddress,
        remote_bundle: SignalPreKeyBundle,
        *,
        reuse_existing: bool = ...,
        known_absent: bool = ...,
        local_identity: LocalIdentityContext | None = ...,
    ) -> SignalSessionRecord: ...

    async def prepare_outgoing_session(
        self,
        address: SignalAddress,
        remote_bundle: SignalPreKeyBundle,
        *,
        reuse_existing: bool = ...,
        known_absent: bool = ...,
        local_identity: LocalIdentityContext | None = ...,
    ) -> PreparedSession: ...

    async def persist_outgoing_sessions_batch(
        self, entries: Sequence[PersistEntry]
    ) -> PersistResult: ...

    async def load_local_identity(self) -> LocalIdentityContext: ...


class SessionStoreLike(Protocol):
    """Structural subset of ``WaSessionStore`` used by the resolver."""

    async def has_session(self, address: SignalAddress) -> bool: ...

    async def get_sessions_batch(
        self, addresses: Sequence[SignalAddress]
    ) -> Sequence[SignalSessionRecord | None]: ...


class IdentityStoreLike(Protocol):
    """Structural subset of ``WaIdentityStore`` used by the resolver."""

    async def get_remote_identity(self, address: SignalAddress) -> bytes | None: ...


class IdentitySyncLike(Protocol):
    """Structural subset of the identity sync API used by the resolver."""

    async def sync_identity_keys(self, jids: Sequence[str]) -> None: ...


class SessionSyncLike(Protocol):
    """Structural subset of the session sync API used by the resolver."""

    async def fetch_key_bundle(
        self, target: KeyBundleFetchTarget
    ) -> FetchedKeyBundle: ...

    async def fetch_key_bundles(
        self, targets: Sequence[KeyBundleFetchTarget]
    ) -> Sequence[KeyBundleResult]: ...


class _PromiseDedup:
    """Coalesce concurrent tasks under one key (mirrors ``PromiseDedup``)."""

    def __init__(self) -> None:
        self._in_flight: dict[str, asyncio.Future[Any]] = {}

    def run(self, key: str, task: Callable[[], Awaitable[T]]) -> Awaitable[T]:
        """Run ``task`` unless one is already in flight under ``key``."""
        existing = self._in_flight.get(key)
        if existing is not None:
            return existing
        loop = asyncio.get_running_loop()
        future: asyncio.Future[T] = loop.create_future()
        self._in_flight[key] = future

        async def _run() -> None:
            try:
                result = await task()
            except BaseException as error:
                if not future.done():
                    future.set_exception(error)
            else:
                if not future.done():
                    future.set_result(result)
            finally:
                if self._in_flight.get(key) is future:
                    del self._in_flight[key]

        asyncio.ensure_future(_run())
        return future


def _to_error(value: object) -> BaseException:
    if isinstance(value, BaseException):
        return value
    if isinstance(value, str):
        return ValueError(value)
    if isinstance(value, (int, float, bool)):
        return ValueError(str(value))
    if isinstance(value, dict):
        message = value.get("message")
        if isinstance(message, str) and message:
            return ValueError(message)
        code = value.get("code")
        if isinstance(code, (str, int)):
            return ValueError(f"unknown error ({code})")
        return ValueError("unknown error")
    message = getattr(value, "message", None)
    if isinstance(message, str) and message:
        return ValueError(message)
    code = getattr(value, "code", None)
    if isinstance(code, (str, int)):
        return ValueError(f"unknown error ({code})")
    return ValueError("unknown error")


class SignalSessionResolver:
    """Resolve Signal sessions for JIDs with identity continuity checks."""

    def __init__(
        self,
        *,
        signal_protocol: SignalProtocolLike,
        session_store: SessionStoreLike,
        identity_store: IdentityStoreLike,
        signal_identity_sync: IdentitySyncLike,
        signal_session_sync: SessionSyncLike,
        logger: Logger | None = None,
    ) -> None:
        self._signal_protocol = signal_protocol
        self._session_store = session_store
        self._identity_store = identity_store
        self._signal_identity_sync = signal_identity_sync
        self._signal_session_sync = signal_session_sync
        self._logger = logger if logger is not None else get_logger("zapy.signal")
        self._dedup = _PromiseDedup()

    async def ensure_session(
        self,
        address: SignalAddress,
        jid: str,
        expected_identity: bytes | bytearray | None = None,
        reason_identity: bool = False,
    ) -> None:
        """Ensure a session exists for ``address``, fetching the bundle if needed."""
        await self._ensure_session_with_dedup(
            address, jid, expected_identity, reason_identity
        )

    async def ensure_sessions_batch(
        self,
        target_jids: Sequence[str],
        expected_identity_by_jid: Mapping[str, bytes | bytearray] | None = None,
    ) -> tuple[SignalResolvedSessionTarget, ...]:
        """Resolve sessions for many JIDs with a single key-bundle fetch."""
        seen_target_jids: set[str] = set()
        normalized_target_jids: list[str] = []
        normalized_target_addresses: list[SignalAddress] = []
        for target_jid in target_jids:
            jid = normalize_device_jid(target_jid)
            if jid in seen_target_jids:
                continue
            seen_target_jids.add(jid)
            normalized_target_jids.append(jid)
            normalized_target_addresses.append(parse_signal_address_from_jid(jid))
        if not normalized_target_jids:
            return ()
        normalized_expected: dict[str, bytes | bytearray] | None = None
        if expected_identity_by_jid:
            normalized_expected = {}
            for jid, identity in expected_identity_by_jid.items():
                try:
                    to_serialized_pub_key(identity)
                    normalized_expected[normalize_device_jid(jid)] = identity
                except Exception as error:
                    self._logger.trace(
                        "ignoring malformed expected identity jid"
                        " during batch normalization",
                        {"jid": jid, "message": str(_to_error(error))},
                    )
        resolved_by_index: list[SignalSessionRecord | None] = list(
            await self._session_store.get_sessions_batch(normalized_target_addresses)
        )

        def _collect() -> tuple[SignalResolvedSessionTarget, ...]:
            targets: list[SignalResolvedSessionTarget] = []
            for index, session in enumerate(resolved_by_index):
                if session is None:
                    continue
                targets.append(
                    SignalResolvedSessionTarget(
                        jid=normalized_target_jids[index],
                        address=normalized_target_addresses[index],
                        session=session,
                    )
                )
            return tuple(targets)

        missing_indices: list[int] = []
        for index, session in enumerate(resolved_by_index):
            expected_identity = (
                normalized_expected.get(normalized_target_jids[index])
                if normalized_expected is not None
                else None
            )
            if session is not None and expected_identity is not None:
                expected_serialized = to_serialized_pub_key(expected_identity)
                if not uint8_equal(session.remote.pub_key, expected_serialized):
                    self._logger.warn(
                        "signal identity mismatch on existing session vs expected",
                        {
                            "jid": normalized_target_jids[index],
                            "source": "session_vs_expected",
                            "session": bytes_to_hex(session.remote.pub_key),
                            "expected": bytes_to_hex(expected_serialized),
                        },
                    )
                    raise ValueError("identity mismatch")
            if session is None:
                missing_indices.append(index)
        if not missing_indices:
            return _collect()
        batch_request = [
            KeyBundleFetchTarget(jid=normalized_target_jids[i]) for i in missing_indices
        ]
        try:
            batch_results = await self._signal_session_sync.fetch_key_bundles(
                batch_request
            )
        except Exception as error:
            self._logger.warn(
                "signal batch key fetch failed",
                {
                    "requested": len(missing_indices),
                    "message": str(_to_error(error)),
                },
            )
            return _collect()

        prepare_target_indices: list[int] = []
        prepare_coros: list[Awaitable[tuple[SignalSessionRecord, bytes]]] = []
        missing_bundle_targets: list[dict[str, str]] = []
        load_task: asyncio.Task[LocalIdentityContext] | None = None

        async def _prepare_one(
            target_address: SignalAddress, bundle: SignalPreKeyBundle
        ) -> tuple[SignalSessionRecord, bytes]:
            nonlocal load_task
            if load_task is None:
                load_task = asyncio.ensure_future(
                    self._signal_protocol.load_local_identity()
                )
            local_identity = await load_task
            prepared = await self._signal_protocol.prepare_outgoing_session(
                target_address,
                bundle,
                reuse_existing=True,
                known_absent=True,
                local_identity=local_identity,
            )
            return prepared.session, prepared.remote_identity

        for position, target_index in enumerate(missing_indices):
            target_jid = normalized_target_jids[target_index]
            batch_result = (
                batch_results[position] if position < len(batch_results) else None
            )
            if batch_result is None or batch_result.bundle is None:
                missing_bundle_targets.append(
                    {
                        "jid": target_jid,
                        "reason": batch_result.error_text
                        if batch_result is not None and batch_result.error_text
                        else "missing key bundle user in response",
                    }
                )
                continue
            expected_identity = (
                normalized_expected.get(target_jid)
                if normalized_expected is not None
                else None
            )
            if expected_identity is not None:
                expected_serialized_identity = to_serialized_pub_key(expected_identity)
                bundle_identity = to_serialized_pub_key(batch_result.bundle.identity)
                if not uint8_equal(bundle_identity, expected_serialized_identity):
                    self._logger.warn(
                        "signal identity mismatch on fetched batch bundle vs expected",
                        {
                            "jid": target_jid,
                            "source": "bundle_vs_expected",
                            "bundle": bytes_to_hex(bundle_identity),
                            "expected": bytes_to_hex(expected_serialized_identity),
                        },
                    )
                    raise ValueError("identity mismatch")
            prepare_target_indices.append(target_index)
            prepare_coros.append(
                _prepare_one(
                    normalized_target_addresses[target_index], batch_result.bundle
                )
            )
        if missing_bundle_targets:
            self._logger.warn(
                "signal batch key fetch returned targets without bundle",
                {
                    "droppedCount": len(missing_bundle_targets),
                    "totalRequested": len(missing_indices),
                    "sample": missing_bundle_targets[:3],
                },
            )
        if not prepare_coros:
            return _collect()
        prepare_results = await asyncio.gather(*prepare_coros, return_exceptions=True)
        batch_entries: list[PersistEntry] = []
        entry_to_target_index: list[int] = []
        fallback_indices: list[int] = []
        fallback_index_set: set[int] = set()
        for target_index, result in zip(prepare_target_indices, prepare_results):
            if isinstance(result, BaseException):
                normalized = _to_error(result)
                if str(normalized) == "identity mismatch":
                    raise normalized
                self._logger.warn(
                    "signal session prepare failed during batch resolution",
                    {
                        "jid": normalized_target_jids[target_index],
                        "message": str(normalized),
                    },
                )
                continue
            session, remote_identity = result
            batch_entries.append(
                PersistEntry(
                    address=normalized_target_addresses[target_index],
                    session=session,
                    remote_identity=remote_identity,
                )
            )
            entry_to_target_index.append(target_index)
        if not batch_entries:
            return _collect()
        try:
            persist_result = (
                await self._signal_protocol.persist_outgoing_sessions_batch(
                    batch_entries
                )
            )
        except Exception as error:
            normalized_persist_error = _to_error(error)
            self._logger.warn(
                "signal batched session persist failed",
                {
                    "requested": len(batch_entries),
                    "message": str(normalized_persist_error),
                },
            )
            for target_index in entry_to_target_index:
                if target_index not in fallback_index_set:
                    fallback_index_set.add(target_index)
                    fallback_indices.append(target_index)
            persist_result = PersistResult(resolved=(), skipped=())
        session_by_address_key: dict[str, SignalSessionRecord] = {}
        for resolved in persist_result.resolved:
            session_by_address_key[signal_address_key(resolved.address)] = (
                resolved.session
            )
        skipped_by_address_key: set[str] = set()
        for skipped in persist_result.skipped:
            skipped_by_address_key.add(signal_address_key(skipped.address))
            self._logger.warn(
                "signal session persist skipped due to identity conflict",
                {
                    "user": skipped.address.user,
                    "server": skipped.address.server,
                    "device": skipped.address.device,
                },
            )
        for entry_target_index in entry_to_target_index:
            addr_key = signal_address_key(
                normalized_target_addresses[entry_target_index]
            )
            session = session_by_address_key.get(addr_key)
            if session is not None:
                resolved_by_index[entry_target_index] = session
                continue
            if addr_key in skipped_by_address_key:
                continue
            if entry_target_index not in fallback_index_set:
                fallback_index_set.add(entry_target_index)
                fallback_indices.append(entry_target_index)
        if fallback_indices:
            fallback_addresses = [
                normalized_target_addresses[i] for i in fallback_indices
            ]
            fallback_sessions = await self._session_store.get_sessions_batch(
                fallback_addresses
            )
            for target_index, session in zip(fallback_indices, fallback_sessions):
                if session is not None:
                    resolved_by_index[target_index] = session
                else:
                    self._logger.warn(
                        "signal session ensure completed without persisted session",
                        {"jid": normalized_target_jids[target_index]},
                    )
        return _collect()

    def _ensure_session_with_dedup(
        self,
        address: SignalAddress,
        jid: str,
        expected_identity: bytes | bytearray | None = None,
        reason_identity: bool = False,
        prefetched_bundle: SignalPreKeyBundle | None = None,
        known_absent: bool = False,
    ) -> Awaitable[SignalSessionRecord | None]:
        expected_identity_key = (
            bytes_to_hex(bytes(expected_identity))
            if expected_identity is not None
            else "none"
        )
        dedup_key = (
            f"signalSession:{signal_address_key(address)}:"
            f"{'1' if reason_identity else '0'}:{expected_identity_key}:"
            f"{'1' if known_absent else '0'}"
        )
        return self._dedup.run(
            dedup_key,
            lambda: self._ensure_session_internal(
                address,
                jid,
                expected_identity,
                reason_identity,
                prefetched_bundle,
                known_absent,
            ),
        )

    async def _ensure_session_internal(
        self,
        address: SignalAddress,
        jid: str,
        expected_identity: bytes | bytearray | None = None,
        reason_identity: bool = False,
        prefetched_bundle: SignalPreKeyBundle | None = None,
        known_absent: bool = False,
    ) -> SignalSessionRecord | None:
        jid_logger = self._logger.child({"jid": jid})
        expected_serialized_identity = (
            to_serialized_pub_key(expected_identity)
            if expected_identity is not None
            else None
        )
        if reason_identity:
            await self._signal_identity_sync.sync_identity_keys([jid])
        if not known_absent and await self._session_store.has_session(address):
            if expected_serialized_identity is not None:
                stored_identity = await self._identity_store.get_remote_identity(
                    address
                )
                if stored_identity is None or not uint8_equal(
                    stored_identity, expected_serialized_identity
                ):
                    jid_logger.warn(
                        "signal identity mismatch on stored identity",
                        {
                            "source": "stored_vs_expected",
                            "expected": bytes_to_hex(expected_serialized_identity),
                            "stored": bytes_to_hex(stored_identity)
                            if stored_identity is not None
                            else None,
                        },
                    )
                    raise ValueError("identity mismatch")
            return None
        if prefetched_bundle is not None:
            fetched = FetchedKeyBundle(jid=jid, bundle=prefetched_bundle)
        else:
            jid_logger.debug("signal session missing, fetching remote key bundle")
            fetched = await self._signal_session_sync.fetch_key_bundle(
                KeyBundleFetchTarget(jid=jid, reason_identity=reason_identity)
            )
        remote_identity = to_serialized_pub_key(fetched.bundle.identity)
        if reason_identity:
            stored_identity = await self._identity_store.get_remote_identity(address)
            if stored_identity is not None and not uint8_equal(
                remote_identity, stored_identity
            ):
                jid_logger.warn(
                    "signal identity mismatch on fetched bundle vs stored",
                    {
                        "source": "remote_vs_stored",
                        "remote": bytes_to_hex(remote_identity),
                        "stored": bytes_to_hex(stored_identity),
                    },
                )
                raise ValueError("identity mismatch")
        if expected_serialized_identity is not None and not uint8_equal(
            remote_identity, expected_serialized_identity
        ):
            jid_logger.warn(
                "signal identity mismatch on fetched bundle vs expected",
                {
                    "source": "remote_vs_expected",
                    "remote": bytes_to_hex(remote_identity),
                    "expected": bytes_to_hex(expected_serialized_identity),
                },
            )
            raise ValueError("identity mismatch")
        session = await self._signal_protocol.establish_outgoing_session(
            address, fetched.bundle, reuse_existing=True, known_absent=known_absent
        )
        jid_logger.debug(
            "signal session synchronized",
            {
                "regId": fetched.bundle.reg_id,
                "hasOneTimeKey": fetched.bundle.one_time_key is not None,
            },
        )
        return session


def create_signal_session_resolver(
    *,
    signal_protocol: SignalProtocolLike,
    session_store: SessionStoreLike,
    identity_store: IdentityStoreLike,
    signal_identity_sync: IdentitySyncLike,
    signal_session_sync: SessionSyncLike,
    logger: Logger | None = None,
) -> SignalSessionResolver:
    """Build a ``SignalSessionResolver`` from its stores and sync APIs."""
    return SignalSessionResolver(
        signal_protocol=signal_protocol,
        session_store=session_store,
        identity_store=identity_store,
        signal_identity_sync=signal_identity_sync,
        signal_session_sync=signal_session_sync,
        logger=logger,
    )


__all__ = [
    "FetchedKeyBundle",
    "IdentityStoreLike",
    "IdentitySyncLike",
    "KeyBundleFetchTarget",
    "KeyBundleResult",
    "SessionStoreLike",
    "SessionSyncLike",
    "SignalProtocolLike",
    "SignalResolvedSessionTarget",
    "SignalSessionResolver",
    "create_signal_session_resolver",
]
