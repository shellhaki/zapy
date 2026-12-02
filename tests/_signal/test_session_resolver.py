"""Port of ``src/signal/session/__tests__/resolver.test.ts``."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from typing import Any, cast

import pytest

from zapy._infra.log import create_noop_logger
from zapy._signal.session import (
    SignalAddress,
    SignalPreKeyBundleOneTimeKey,
    SignalPreKeyBundleSignedKey,
    SignalPreKeyBundle,
    signal_address_key,
)
from zapy._signal.session.protocol import (
    PersistEntry,
    PersistResult,
    PreparedSession,
    ResolvedEntry,
)
from zapy._signal.session.resolver import (
    FetchedKeyBundle,
    KeyBundleFetchTarget,
    KeyBundleResult,
    SignalResolvedSessionTarget,
    SignalSessionResolver,
    create_signal_session_resolver,
)


def _raw(length: int, fill: int) -> bytes:
    return bytes([fill & 0xFF]) * length


def _bundle(seed: int) -> SignalPreKeyBundle:
    return SignalPreKeyBundle(
        reg_id=seed,
        identity=_raw(32, seed),
        signed_key=SignalPreKeyBundleSignedKey(
            id=seed,
            public_key=_raw(32, seed + 1),
            signature=_raw(64, seed + 2),
        ),
        one_time_key=SignalPreKeyBundleOneTimeKey(
            id=seed + 3, public_key=_raw(32, seed + 4)
        ),
    )


def _address(user: str = "5511999999999", device: int = 2) -> SignalAddress:
    return SignalAddress(user=user, device=device, server="s.whatsapp.net")


_JID = "5511999999999:2@s.whatsapp.net"


BundleHandler = Callable[[KeyBundleFetchTarget], Awaitable[FetchedKeyBundle]]
BundlesHandler = Callable[
    [Sequence[KeyBundleFetchTarget]], Awaitable[Sequence[KeyBundleResult]]
]


class _SessionStoreFake:
    """Dict-backed session store double (mirrors the TS inline mocks)."""

    def __init__(self) -> None:
        self.sessions: dict[str, Any] = {}

    async def has_session(self, address: SignalAddress) -> bool:
        return signal_address_key(address) in self.sessions

    async def get_sessions_batch(
        self, addresses: Sequence[SignalAddress]
    ) -> list[Any | None]:
        return [self.sessions.get(signal_address_key(a)) for a in addresses]


class _IdentityStoreFake:
    """Remote-identity double returning a fixed identity (or none)."""

    def __init__(self, identity: bytes | None = None) -> None:
        self.identity = identity

    async def get_remote_identity(self, address: SignalAddress) -> bytes | None:
        return self.identity


class _IdentitySyncFake:
    def __init__(self) -> None:
        self.calls = 0

    async def sync_identity_keys(self, jids: Sequence[str]) -> None:
        self.calls += 1


class _SessionSyncFake:
    def __init__(
        self,
        on_bundle: BundleHandler | None = None,
        on_bundles: BundlesHandler | None = None,
    ) -> None:
        self.bundle_calls = 0
        self.bundles_calls = 0
        self._on_bundle = on_bundle
        self._on_bundles = on_bundles

    async def fetch_key_bundle(self, target: KeyBundleFetchTarget) -> FetchedKeyBundle:
        self.bundle_calls += 1
        assert self._on_bundle is not None, "unexpected fetch_key_bundle call"
        return await self._on_bundle(target)

    async def fetch_key_bundles(
        self, targets: Sequence[KeyBundleFetchTarget]
    ) -> Sequence[KeyBundleResult]:
        self.bundles_calls += 1
        assert self._on_bundles is not None, "unexpected fetch_key_bundles call"
        return await self._on_bundles(targets)


class _ProtocolFake:
    """SignalProtocol double with per-test hooks (mirrors the TS `as never` mocks)."""

    def __init__(self) -> None:
        self.establish_calls = 0
        self.prepare_calls = 0
        self.persist_calls = 0
        self.on_establish: (
            Callable[[SignalAddress, SignalPreKeyBundle], Awaitable[Any]] | None
        ) = None
        self.on_prepare: (
            Callable[[SignalAddress, SignalPreKeyBundle], Awaitable[PreparedSession]]
            | None
        ) = None
        self.on_persist: (
            Callable[[Sequence[PersistEntry]], Awaitable[PersistResult]] | None
        ) = None
        self.on_load_identity: Callable[[], Awaitable[Any]] | None = None

    async def establish_outgoing_session(
        self,
        address: SignalAddress,
        remote_bundle: SignalPreKeyBundle,
        *,
        reuse_existing: bool = False,
        known_absent: bool = False,
        local_identity: Any | None = None,
    ) -> Any:
        self.establish_calls += 1
        assert self.on_establish is not None, "unexpected establish call"
        return await self.on_establish(address, remote_bundle)

    async def prepare_outgoing_session(
        self,
        address: SignalAddress,
        remote_bundle: SignalPreKeyBundle,
        *,
        reuse_existing: bool = False,
        known_absent: bool = False,
        local_identity: Any | None = None,
    ) -> PreparedSession:
        self.prepare_calls += 1
        assert self.on_prepare is not None, "unexpected prepare call"
        return await self.on_prepare(address, remote_bundle)

    async def persist_outgoing_sessions_batch(
        self, entries: Sequence[PersistEntry]
    ) -> PersistResult:
        self.persist_calls += 1
        assert self.on_persist is not None, "unexpected persist call"
        return await self.on_persist(entries)

    async def load_local_identity(self) -> Any:
        assert self.on_load_identity is not None, "unexpected load call"
        return await self.on_load_identity()


async def test_rejects_identity_mismatch_on_reason_identity_sync() -> None:
    protocol = _ProtocolFake()
    sessions = _SessionStoreFake()
    identities = _IdentityStoreFake(identity=_raw(33, 9))
    identity_sync = _IdentitySyncFake()

    async def _fetch_one(target: KeyBundleFetchTarget) -> FetchedKeyBundle:
        return FetchedKeyBundle(jid=target.jid, bundle=_bundle(1))

    session_sync = _SessionSyncFake(on_bundle=_fetch_one)
    resolver = create_signal_session_resolver(
        signal_protocol=protocol,
        session_store=sessions,
        identity_store=identities,
        signal_identity_sync=identity_sync,
        signal_session_sync=session_sync,
        logger=create_noop_logger(),
    )

    with pytest.raises(ValueError, match="identity mismatch"):
        await resolver.ensure_session(_address(), _JID, None, True)

    assert identity_sync.calls == 1


async def test_batch_does_not_fallback_to_single_fetch() -> None:
    protocol = _ProtocolFake()
    sessions = _SessionStoreFake()

    async def _prepare(
        address: SignalAddress, bundle: SignalPreKeyBundle
    ) -> PreparedSession:
        marker = cast(Any, {"marker": signal_address_key(address)})
        return PreparedSession(
            session=marker,
            remote_identity=_raw(33, 0),
            reused_existing=False,
        )

    async def _persist(entries: Sequence[PersistEntry]) -> PersistResult:
        resolved = []
        for entry in entries:
            key = signal_address_key(entry.address)
            sessions.sessions[key] = entry.session
            resolved.append(ResolvedEntry(address=entry.address, session=entry.session))
        return PersistResult(resolved=tuple(resolved), skipped=())

    protocol.on_prepare = _prepare
    protocol.on_persist = _persist

    async def _load() -> Any:
        return {
            "regId": 1,
            "staticKeyPair": {"pubKey": _raw(33, 0), "privKey": _raw(32, 0)},
        }

    protocol.on_load_identity = _load

    async def _bundles(
        targets: Sequence[KeyBundleFetchTarget],
    ) -> Sequence[KeyBundleResult]:
        return [
            KeyBundleResult(jid="5511888888888:1@s.whatsapp.net", bundle=_bundle(2)),
            KeyBundleResult(
                jid="5511777777777:2@s.whatsapp.net", error_text="not found"
            ),
        ]

    session_sync = _SessionSyncFake(on_bundles=_bundles)
    resolver = create_signal_session_resolver(
        signal_protocol=protocol,
        session_store=sessions,
        identity_store=_IdentityStoreFake(),
        signal_identity_sync=_IdentitySyncFake(),
        signal_session_sync=session_sync,
        logger=create_noop_logger(),
    )

    resolved = await resolver.ensure_sessions_batch(
        [
            "5511888888888:1@s.whatsapp.net",
            "5511777777777:2@s.whatsapp.net",
        ]
    )

    assert session_sync.bundles_calls == 1
    assert session_sync.bundle_calls == 0
    assert protocol.prepare_calls == 1
    assert [target.jid for target in resolved] == ["5511888888888:1@s.whatsapp.net"]


async def test_deduplicates_concurrent_ensure_session() -> None:
    protocol = _ProtocolFake()

    async def _establish(address: SignalAddress, bundle: SignalPreKeyBundle) -> None:
        return None

    async def _fetch_one(target: KeyBundleFetchTarget) -> FetchedKeyBundle:
        await asyncio.sleep(0.01)
        return FetchedKeyBundle(jid=target.jid, bundle=_bundle(7))

    protocol.on_establish = _establish
    session_sync = _SessionSyncFake(on_bundle=_fetch_one)
    resolver = create_signal_session_resolver(
        signal_protocol=protocol,
        session_store=_SessionStoreFake(),
        identity_store=_IdentityStoreFake(),
        signal_identity_sync=_IdentitySyncFake(),
        signal_session_sync=session_sync,
        logger=create_noop_logger(),
    )

    await asyncio.gather(
        resolver.ensure_session(_address(), _JID),
        resolver.ensure_session(_address(), _JID),
    )

    assert session_sync.bundle_calls == 1
    assert protocol.establish_calls == 1


async def test_single_and_batch_do_not_share_a_promise() -> None:
    protocol = _ProtocolFake()
    sessions = _SessionStoreFake()
    has_session = False
    session_record: Any = {"marker": "shared"}

    async def _establish(address: SignalAddress, bundle: SignalPreKeyBundle) -> Any:
        nonlocal has_session
        has_session = True
        sessions.sessions[signal_address_key(address)] = session_record
        return session_record

    async def _prepare(
        address: SignalAddress, bundle: SignalPreKeyBundle
    ) -> PreparedSession:
        return PreparedSession(
            session=cast(Any, session_record),
            remote_identity=_raw(33, 0),
            reused_existing=False,
        )

    async def _persist(entries: Sequence[PersistEntry]) -> PersistResult:
        nonlocal has_session
        resolved = []
        for entry in entries:
            if has_session:
                resolved.append(
                    ResolvedEntry(
                        address=entry.address,
                        session=sessions.sessions[signal_address_key(entry.address)],
                    )
                )
            else:
                has_session = True
                sessions.sessions[signal_address_key(entry.address)] = entry.session
                resolved.append(
                    ResolvedEntry(address=entry.address, session=entry.session)
                )
        return PersistResult(resolved=tuple(resolved), skipped=())

    protocol.on_establish = _establish
    protocol.on_prepare = _prepare
    protocol.on_persist = _persist

    async def _load() -> Any:
        return {
            "regId": 1,
            "staticKeyPair": {"pubKey": _raw(33, 0), "privKey": _raw(32, 0)},
        }

    protocol.on_load_identity = _load

    async def _fetch_one(target: KeyBundleFetchTarget) -> FetchedKeyBundle:
        await asyncio.sleep(0.02)
        return FetchedKeyBundle(jid=target.jid, bundle=_bundle(8))

    async def _bundles(
        targets: Sequence[KeyBundleFetchTarget],
    ) -> Sequence[KeyBundleResult]:
        return [KeyBundleResult(jid=_JID, bundle=_bundle(8))]

    session_sync = _SessionSyncFake(on_bundle=_fetch_one, on_bundles=_bundles)

    class _FlagSessionStore(_SessionStoreFake):
        async def has_session(self, address: SignalAddress) -> bool:
            return has_session

        async def get_sessions_batch(
            self, addresses: Sequence[SignalAddress]
        ) -> list[Any | None]:
            return [session_record if has_session else None for _ in addresses]

    resolver = create_signal_session_resolver(
        signal_protocol=protocol,
        session_store=_FlagSessionStore(),
        identity_store=_IdentityStoreFake(),
        signal_identity_sync=_IdentitySyncFake(),
        signal_session_sync=session_sync,
        logger=create_noop_logger(),
    )

    single = asyncio.ensure_future(resolver.ensure_session(_address(), _JID))
    await asyncio.sleep(0)
    batch_result = await resolver.ensure_sessions_batch([_JID])
    await single

    assert session_sync.bundle_calls == 1
    assert session_sync.bundles_calls == 1
    # knownAbsent is part of the dedup key: single-call and batch
    # both compute independently; persist-time recheck picks the winner.
    assert protocol.establish_calls + protocol.prepare_calls == 2
    assert protocol.persist_calls == 1
    assert len(batch_result) == 1
    assert batch_result[0].jid == _JID
    assert batch_result[0].session is session_record


async def test_keeps_stricter_identity_checks_for_concurrent_calls() -> None:
    protocol = _ProtocolFake()
    sessions = _SessionStoreFake()
    sessions.sessions[signal_address_key(_address())] = {"marker": "existing"}
    identities = _IdentityStoreFake(identity=_raw(33, 1))
    identity_sync = _IdentitySyncFake()

    async def _fetch_one(target: KeyBundleFetchTarget) -> FetchedKeyBundle:
        return FetchedKeyBundle(jid=target.jid, bundle=_bundle(7))

    session_sync = _SessionSyncFake(on_bundle=_fetch_one)
    resolver = create_signal_session_resolver(
        signal_protocol=protocol,
        session_store=sessions,
        identity_store=identities,
        signal_identity_sync=identity_sync,
        signal_session_sync=session_sync,
        logger=create_noop_logger(),
    )

    results = await asyncio.gather(
        resolver.ensure_session(_address(), _JID),
        resolver.ensure_session(_address(), _JID, _raw(32, 9), True),
        return_exceptions=True,
    )

    assert results[0] is None
    assert isinstance(results[1], ValueError)
    assert "identity mismatch" in str(results[1])
    assert identity_sync.calls == 1


async def test_batch_degrades_when_local_identity_load_fails() -> None:
    protocol = _ProtocolFake()

    async def _load() -> Any:
        raise ValueError("registration info not found")

    protocol.on_load_identity = _load

    async def _bundles(
        targets: Sequence[KeyBundleFetchTarget],
    ) -> Sequence[KeyBundleResult]:
        return [KeyBundleResult(jid=_JID, bundle=_bundle(8))]

    async def _fetch_one(target: KeyBundleFetchTarget) -> FetchedKeyBundle:
        return FetchedKeyBundle(jid=target.jid, bundle=_bundle(8))

    session_sync = _SessionSyncFake(on_bundle=_fetch_one, on_bundles=_bundles)
    resolver: SignalSessionResolver = create_signal_session_resolver(
        signal_protocol=protocol,
        session_store=_SessionStoreFake(),
        identity_store=_IdentityStoreFake(),
        signal_identity_sync=_IdentitySyncFake(),
        signal_session_sync=session_sync,
        logger=create_noop_logger(),
    )

    resolved: tuple[
        SignalResolvedSessionTarget, ...
    ] = await resolver.ensure_sessions_batch([_JID])
    assert resolved == ()
