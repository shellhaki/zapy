"""Trusted-contact token coordinator tests (mirrors trusted-contact-token tests)."""

from __future__ import annotations

import asyncio
import time
from typing import Any

# NOTE: the store import stays first — importing `zapy._auth.types` before
# any `zapy._store` module trips a pre-existing store/auth/signal cycle.
from zapy._store.contracts.privacy_token import WaStoredPrivacyTokenRecord
from zapy._store.memory.privacy_token import WaPrivacyTokenMemoryStore
from zapy._auth.types import WaAuthCredentials
from zapy._client.coordinators.trusted_contact_token import (
    ParsedPrivacyToken,
    WaTrustedContactTokenCoordinator,
    WaTrustedContactTokenRuntime,
)
from zapy._crypto.curves.types import SignalKeyPair
from zapy._infra.log import Logger, create_noop_logger
from zapy._message.messaging import create_server_clock
from zapy._signal.types import RegistrationInfo, SignedPreKeyRecord
from zapy._transport.types import BinaryNode


def _make_credentials(me_lid: str | None) -> WaAuthCredentials | None:
    if me_lid is None:
        return None
    pair = SignalKeyPair(pub_key=b"\x01" * 32, priv_key=b"\x02" * 32)
    return WaAuthCredentials(
        noise_key_pair=pair,
        registration_info=RegistrationInfo(registration_id=1, identity_key_pair=pair),
        signed_pre_key=SignedPreKeyRecord(
            key_id=1, key_pair=pair, signature=b"\x03" * 64
        ),
        adv_secret_key=b"\x04" * 32,
        me_lid=me_lid,
    )


class _FakeRuntime(WaTrustedContactTokenRuntime):
    def __init__(
        self, me_lid: str | None = "551199999:0@lid", query_delay_s: float = 0.0
    ) -> None:
        self._me_lid = me_lid
        self._query_delay_s = query_delay_s
        self.queries: list[tuple[str, BinaryNode]] = []
        self.emitted: list[tuple[str, dict[str, Any]]] = []

    async def query_with_context(
        self,
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        if self._query_delay_s:
            await asyncio.sleep(self._query_delay_s)
        self.queries.append((context, node))
        return BinaryNode(tag="iq", attrs={"type": "result"})

    def emit_event(self, event: str, payload: dict[str, Any]) -> None:
        self.emitted.append((event, payload))

    def get_current_credentials(self) -> WaAuthCredentials | None:
        return _make_credentials(self._me_lid)


class _WarnCapture(Logger):
    def __init__(self) -> None:
        self.warnings: list[tuple[str, dict[str, Any] | None]] = []

    @property
    def level(self) -> str:
        return "error"

    def trace(self, message: str, context: dict[str, Any] | None = None) -> None:
        pass

    def debug(self, message: str, context: dict[str, Any] | None = None) -> None:
        pass

    def info(self, message: str, context: dict[str, Any] | None = None) -> None:
        pass

    def warn(self, message: str, context: dict[str, Any] | None = None) -> None:
        self.warnings.append((message, context))

    def error(self, message: str, context: dict[str, Any] | None = None) -> None:
        pass

    def child(self, bindings: dict[str, Any], level: str | None = None) -> Logger:
        return self


def _now_s() -> int:
    return int(time.time())


async def test_uses_fresh_tc_token_for_message_fanout() -> None:
    store = WaPrivacyTokenMemoryStore()
    runtime = _FakeRuntime()
    coordinator = WaTrustedContactTokenCoordinator(
        logger=create_noop_logger(),
        store=store,
        runtime=runtime,
        server_clock=create_server_clock(lambda: None),
        duration_s=60,
        num_buckets=2,
    )
    await store.upsert(
        WaStoredPrivacyTokenRecord(
            jid="551100000000@s.whatsapp.net",
            updated_at_ms=int(time.time() * 1000),
            tc_token=b"\x01\x02\x03",
            tc_token_timestamp=_now_s(),
        )
    )
    node = await coordinator.resolve_token_for_message("551100000000@s.whatsapp.net")
    assert node is not None
    assert node.tag == "tctoken"
    assert node.content == b"\x01\x02\x03"
    assert runtime.queries == []


async def test_falls_back_to_cs_token_when_tc_token_expired() -> None:
    store = WaPrivacyTokenMemoryStore()
    runtime = _FakeRuntime()
    coordinator = WaTrustedContactTokenCoordinator(
        logger=create_noop_logger(),
        store=store,
        runtime=runtime,
        server_clock=create_server_clock(lambda: None),
        duration_s=60,
        num_buckets=1,
    )
    await store.upsert(
        WaStoredPrivacyTokenRecord(
            jid="551100000000@s.whatsapp.net",
            updated_at_ms=int(time.time() * 1000),
            tc_token=b"\x01\x02\x03",
            tc_token_timestamp=1,
        )
    )
    await coordinator.handle_nct_salt_sync(b"\x09\x08\x07\x06")
    node = await coordinator.resolve_token_for_message("551100000000@s.whatsapp.net")
    assert node is not None
    assert node.tag == "cstoken"
    assert isinstance(node.content, bytes)
    assert len(node.content) > 0


async def test_persists_incoming_tokens_and_emits_event() -> None:
    logger = _WarnCapture()
    store = WaPrivacyTokenMemoryStore()
    runtime = _FakeRuntime()
    coordinator = WaTrustedContactTokenCoordinator(
        logger=logger,
        store=store,
        runtime=runtime,
        server_clock=create_server_clock(lambda: None),
    )
    tokens = [
        ParsedPrivacyToken(
            type="trusted_contact", token_bytes=b"\x01", timestamp_s=100
        ),
        ParsedPrivacyToken(type="unsupported", token_bytes=b"\x02", timestamp_s=101),
    ]
    await coordinator.handle_incoming_token("551100000000@s.whatsapp.net", tokens)
    record = await store.get_by_jid("551100000000@s.whatsapp.net")
    assert record is not None
    assert record.tc_token == b"\x01"
    assert record.tc_token_timestamp == 100
    assert len(runtime.emitted) == 1
    assert runtime.emitted[0][0] == "debug_privacy_token"
    assert len(logger.warnings) == 1


async def test_deduplicates_sender_token_issue_and_respects_bucket() -> None:
    store = WaPrivacyTokenMemoryStore()
    runtime = _FakeRuntime(query_delay_s=0.02)
    coordinator = WaTrustedContactTokenCoordinator(
        logger=create_noop_logger(),
        store=store,
        runtime=runtime,
        server_clock=create_server_clock(lambda: None),
        sender_duration_s=120,
    )
    await asyncio.gather(
        coordinator.maybe_issue_sender_token("551100000000@s.whatsapp.net"),
        coordinator.maybe_issue_sender_token("551100000000@s.whatsapp.net"),
    )
    assert len(runtime.queries) == 1
    stored = await store.get_by_jid("551100000000@s.whatsapp.net")
    assert stored is not None
    assert stored.tc_token_sender_timestamp
    await coordinator.maybe_issue_sender_token("551100000000@s.whatsapp.net")
    assert len(runtime.queries) == 1


async def test_reissues_token_on_identity_change_when_sender_token_valid() -> None:
    store = WaPrivacyTokenMemoryStore()
    runtime = _FakeRuntime()
    coordinator = WaTrustedContactTokenCoordinator(
        logger=create_noop_logger(),
        store=store,
        runtime=runtime,
        server_clock=create_server_clock(lambda: None),
        sender_duration_s=300,
        sender_num_buckets=2,
    )
    sender_timestamp_s = _now_s() - 10
    await store.upsert(
        WaStoredPrivacyTokenRecord(
            jid="551100000000@s.whatsapp.net",
            updated_at_ms=int(time.time() * 1000),
            tc_token_sender_timestamp=sender_timestamp_s,
        )
    )
    await coordinator.reissue_on_identity_change("551100000000@s.whatsapp.net")
    assert len(runtime.queries) == 1
    context, node = runtime.queries[0]
    assert context == "issue-privacy-token"
    assert isinstance(node.content, list)
    tokens_node = node.content[0]
    assert isinstance(tokens_node.content, list)
    assert node.attrs["to"] == "s.whatsapp.net"
    assert tokens_node.content[0].attrs["t"] == str(sender_timestamp_s)
