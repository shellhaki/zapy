"""Trusted-contact token coordinator (mirrors ``WaTrustedContactTokenCoordinator``).

TEMPORARY (sibling layers not yet ported): the ``WA_TC_TOKEN_DEFAULTS`` /
``tc-token`` / ``cs-token`` / ``cs-token-generator`` pieces below are verbatim
ports of ``src/protocol/privacy-token.ts`` and ``src/client/tokens/``. They
move to ``zapy._protocol.*`` / ``zapy._client.tokens`` once those land; the
call sites already match the canonical shapes.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from zapy._auth.types import WaAuthCredentials
from zapy._crypto.core.primitives import hmac_sha256_sign
from zapy._infra.log import Logger
from zapy._message.messaging import PromiseDedup, ServerClock
from zapy._store.contracts.privacy_token import (
    WaPrivacyTokenStore,
    WaStoredPrivacyTokenRecord,
)
from zapy._transport.node.builders.privacy_token import (
    BuildPrivacyTokenIqInput,
    build_cs_token_message_node,
    build_privacy_token_iq_node,
    build_tc_token_message_node,
)
from zapy._transport.types import BinaryNode
from zapy._util.bytes import encode_utf8_text
from zapy._util.collections import set_bounded_map_entry
from zapy._util.primitives import to_error

# Verbatim ``src/protocol/privacy-token.ts``.
_TRUSTED_CONTACT_TOKEN_TYPE: str = "trusted_contact"
_TC_TOKEN_DEFAULTS: dict[str, int] = {
    "DURATION_S": 604_800,
    "NUM_BUCKETS": 4,
    "SENDER_DURATION_S": 604_800,
    "SENDER_NUM_BUCKETS": 4,
    "MAX_DURATION_S": 15_552_000,
}

_NCT_SALT_SENTINEL_JID: str = "__nct_salt__"
_CS_TOKEN_CACHE_MAX: int = 5


def compute_bucket(unix_time_s: int, duration_s: int) -> int:
    """Bucket index of ``unix_time_s`` under ``duration_s``-wide buckets."""
    return unix_time_s // duration_s


def token_expiration_cutoff_s(now_s: int, duration_s: int, num_buckets: int) -> int:
    """Oldest ``tokenTimestampS`` still accepted at ``now_s``."""
    return (compute_bucket(now_s, duration_s) - num_buckets) * duration_s


def is_token_expired(
    token_timestamp_s: int, now_s: int, duration_s: int, num_buckets: int
) -> bool:
    """Whether a token stamped at ``token_timestamp_s`` has expired."""
    return token_timestamp_s < token_expiration_cutoff_s(now_s, duration_s, num_buckets)


def should_send_new_token(
    sender_timestamp_s: int, now_s: int, sender_duration_s: int
) -> bool:
    """Whether the sender token crossed into a new bucket since it was issued."""
    return compute_bucket(sender_timestamp_s, sender_duration_s) != compute_bucket(
        now_s, sender_duration_s
    )


def clamp_duration(duration_s: int, max_duration_s: int) -> int:
    """Cap ``duration_s`` at ``max_duration_s``."""
    return min(duration_s, max_duration_s)


class CsTokenGenerator:
    """HMAC-based ``<cstoken>`` fallback generator (mirrors ``CsTokenGenerator``)."""

    def __init__(self) -> None:
        self._cached_salt: bytes | None = None
        self._cache: dict[str, bytes] = {}

    def generate(self, nct_salt: bytes | bytearray, account_lid: str) -> bytes:
        """Derive the ``cstoken`` hash for ``account_lid`` under ``nct_salt``."""
        salt = bytes(nct_salt)
        if self._is_same_salt(salt):
            cached = self._cache.get(account_lid)
            if cached is not None:
                return cached
        result = hmac_sha256_sign(salt, encode_utf8_text(account_lid))
        if not self._is_same_salt(salt):
            self._cached_salt = salt
            self._cache.clear()
        set_bounded_map_entry(self._cache, account_lid, result, _CS_TOKEN_CACHE_MAX)
        return result

    def invalidate(self) -> None:
        """Drop the cached salt and every derived token."""
        self._cached_salt = None
        self._cache.clear()

    def _is_same_salt(self, salt: bytes) -> bool:
        return self._cached_salt is not None and self._cached_salt == salt


@dataclass(frozen=True, slots=True)
class ParsedPrivacyToken:
    """One parsed ``<token>`` of a ``privacy_token`` notification (verbatim shape)."""

    type: str
    token_bytes: bytes
    timestamp_s: int


class WaTrustedContactTokenRuntime(Protocol):
    """Transport callbacks the coordinator needs (mirrors the TS runtime)."""

    async def query_with_context(
        self,
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode: ...

    def emit_event(self, event: str, payload: dict[str, Any]) -> None: ...

    def get_current_credentials(self) -> WaAuthCredentials | None: ...


@dataclass(frozen=True, slots=True)
class WaTrustedContactTokenConfig:
    """Resolved token durations (verbatim ``WaTrustedContactTokenConfig``)."""

    duration_s: int
    num_buckets: int
    sender_duration_s: int
    sender_num_buckets: int
    max_duration_s: int


class WaTrustedContactTokenCoordinator:
    """Resolves and issues trusted-contact / contact-salt privacy tokens."""

    def __init__(
        self,
        *,
        logger: Logger,
        store: WaPrivacyTokenStore,
        runtime: WaTrustedContactTokenRuntime,
        server_clock: ServerClock,
        duration_s: int | None = None,
        num_buckets: int | None = None,
        sender_duration_s: int | None = None,
        sender_num_buckets: int | None = None,
        max_duration_s: int | None = None,
        get_config_overrides: Callable[[], dict[str, int]] | None = None,
    ) -> None:
        self._logger = logger
        self._store = store
        self._runtime = runtime
        self._server_clock = server_clock
        resolved_max = (
            max_duration_s
            if max_duration_s is not None
            else _TC_TOKEN_DEFAULTS["MAX_DURATION_S"]
        )
        self._base_config = WaTrustedContactTokenConfig(
            duration_s=clamp_duration(
                duration_s
                if duration_s is not None
                else _TC_TOKEN_DEFAULTS["DURATION_S"],
                resolved_max,
            ),
            num_buckets=num_buckets
            if num_buckets is not None
            else _TC_TOKEN_DEFAULTS["NUM_BUCKETS"],
            sender_duration_s=clamp_duration(
                sender_duration_s
                if sender_duration_s is not None
                else _TC_TOKEN_DEFAULTS["SENDER_DURATION_S"],
                resolved_max,
            ),
            sender_num_buckets=sender_num_buckets
            if sender_num_buckets is not None
            else _TC_TOKEN_DEFAULTS["SENDER_NUM_BUCKETS"],
            max_duration_s=resolved_max,
        )
        self._get_config_overrides = get_config_overrides
        self._cs_token_generator = CsTokenGenerator()
        self._sender_token_dedup = PromiseDedup()
        self._cached_nct_salt: bytes | None = None
        self._nct_salt_hydrated = False

    def _resolve_config(self) -> WaTrustedContactTokenConfig:
        overrides = self._get_config_overrides() if self._get_config_overrides else None
        if not overrides:
            return self._base_config
        max_duration_s = overrides.get(
            "max_duration_s", self._base_config.max_duration_s
        )
        return WaTrustedContactTokenConfig(
            duration_s=clamp_duration(
                overrides.get("duration_s", self._base_config.duration_s),
                max_duration_s,
            ),
            num_buckets=overrides.get("num_buckets", self._base_config.num_buckets),
            sender_duration_s=clamp_duration(
                overrides.get("sender_duration_s", self._base_config.sender_duration_s),
                max_duration_s,
            ),
            sender_num_buckets=overrides.get(
                "sender_num_buckets", self._base_config.sender_num_buckets
            ),
            max_duration_s=max_duration_s,
        )

    async def resolve_receiver_token_node(self, jid: str) -> BinaryNode | None:
        """Return the non-expired receiver ``<tctoken>`` for ``jid``, if any."""
        record = await self._store.get_by_jid(jid)
        if record is None or record.tc_token is None:
            return None
        if record.tc_token_timestamp is None:
            return None
        config = self._resolve_config()
        now_s = self._server_clock.now_seconds()
        if is_token_expired(
            record.tc_token_timestamp, now_s, config.duration_s, config.num_buckets
        ):
            return None
        return build_tc_token_message_node(record.tc_token)

    async def resolve_token_for_message(self, recipient_jid: str) -> BinaryNode | None:
        """Return the ``<tctoken>`` or fallback ``<cstoken>`` for ``recipient_jid``."""
        tc_token_node = await self.resolve_receiver_token_node(recipient_jid)
        if tc_token_node is not None:
            return tc_token_node
        nct_salt = await self._get_nct_salt()
        if not nct_salt:
            return None
        credentials = self._runtime.get_current_credentials()
        me_lid = credentials.me_lid if credentials is not None else None
        if not me_lid:
            return None
        token_hash = self._cs_token_generator.generate(nct_salt, me_lid)
        return build_cs_token_message_node(token_hash)

    async def handle_incoming_token(
        self,
        from_jid: str,
        tokens: list[ParsedPrivacyToken] | tuple[ParsedPrivacyToken, ...],
    ) -> None:
        """Persist incoming trusted-contact tokens and emit debug events."""
        now_ms = int(time.time() * 1000)
        for token in tokens:
            if token.type != _TRUSTED_CONTACT_TOKEN_TYPE:
                self._logger.warn(
                    "ignoring unknown privacy token type", {"type": token.type}
                )
                continue
            await self._store.upsert(
                WaStoredPrivacyTokenRecord(
                    jid=from_jid,
                    updated_at_ms=now_ms,
                    tc_token=bytes(token.token_bytes),
                    tc_token_timestamp=token.timestamp_s,
                )
            )
            self._runtime.emit_event(
                "debug_privacy_token",
                {
                    "jid": from_jid,
                    "timestampS": token.timestamp_s,
                    "type": token.type,
                    "source": "notification",
                },
            )

    async def maybe_issue_sender_token(self, recipient_jid: str) -> None:
        """Issue a fresh sender token unless the current bucket already has one."""

        async def _issue() -> None:
            now_s = self._server_clock.now_seconds()
            record = await self._store.get_by_jid(recipient_jid)
            sender_timestamp_s = (
                record.tc_token_sender_timestamp if record is not None else None
            )
            config = self._resolve_config()
            if sender_timestamp_s is not None and sender_timestamp_s > 0:
                if not should_send_new_token(
                    sender_timestamp_s, now_s, config.sender_duration_s
                ):
                    return
            await self._issue_privacy_token(recipient_jid, now_s)
            await self._store.upsert(
                WaStoredPrivacyTokenRecord(
                    jid=recipient_jid,
                    updated_at_ms=int(time.time() * 1000),
                    tc_token_sender_timestamp=now_s,
                )
            )

        await self._sender_token_dedup.run(recipient_jid, _issue)

    async def reissue_on_identity_change(self, jid: str) -> None:
        """Re-issue the sender token after a device identity change, if valid."""
        record = await self._store.get_by_jid(jid)
        if record is None or not record.tc_token_sender_timestamp:
            return
        now_s = self._server_clock.now_seconds()
        config = self._resolve_config()
        if is_token_expired(
            record.tc_token_sender_timestamp,
            now_s,
            config.sender_duration_s,
            config.sender_num_buckets,
        ):
            return
        try:
            await self._issue_privacy_token(jid, record.tc_token_sender_timestamp)
        except Exception as error:
            normalized = to_error(error)
            message = str(normalized.args[0]) if normalized.args else ""
            self._logger.warn(
                "send-tc-token-device-identity-change-failed",
                {"jid": jid, "message": message},
            )

    async def hydrate_from_history_sync(
        self,
        conversations: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    ) -> None:
        """Seed token rows from a history-sync conversation list."""
        now_ms = int(time.time() * 1000)
        records: list[WaStoredPrivacyTokenRecord] = []
        for conv in conversations:
            if (
                not conv.get("tc_token")
                and not conv.get("tc_token_timestamp")
                and not conv.get("tc_token_sender_timestamp")
            ):
                continue
            records.append(
                WaStoredPrivacyTokenRecord(
                    jid=str(conv["jid"]),
                    updated_at_ms=now_ms,
                    tc_token=conv.get("tc_token"),
                    tc_token_timestamp=conv.get("tc_token_timestamp"),
                    tc_token_sender_timestamp=conv.get("tc_token_sender_timestamp"),
                )
            )
        if records:
            await self._store.upsert_batch(records)

    async def handle_nct_salt_sync(self, salt: bytes | bytearray | None) -> None:
        """Apply an ``nct_salt`` sync: store it, or clear it when ``None``."""
        if salt:
            salt_bytes = bytes(salt)
            await self._store.upsert(
                WaStoredPrivacyTokenRecord(
                    jid=_NCT_SALT_SENTINEL_JID,
                    updated_at_ms=int(time.time() * 1000),
                    nct_salt=salt_bytes,
                )
            )
            self._cached_nct_salt = salt_bytes
        else:
            await self._store.delete_by_jid(_NCT_SALT_SENTINEL_JID)
            self._cached_nct_salt = None
        self._nct_salt_hydrated = True
        self._cs_token_generator.invalidate()

    async def hydrate_nct_salt_from_history_sync(self, salt: bytes | bytearray) -> None:
        """Seed the ``nct_salt`` row from a history-sync payload."""
        salt_bytes = bytes(salt)
        await self._store.upsert(
            WaStoredPrivacyTokenRecord(
                jid=_NCT_SALT_SENTINEL_JID,
                updated_at_ms=int(time.time() * 1000),
                nct_salt=salt_bytes,
            )
        )
        self._cached_nct_salt = salt_bytes
        self._nct_salt_hydrated = True

    async def _get_nct_salt(self) -> bytes | None:
        if self._nct_salt_hydrated:
            return self._cached_nct_salt
        record = await self._store.get_by_jid(_NCT_SALT_SENTINEL_JID)
        self._cached_nct_salt = record.nct_salt if record is not None else None
        self._nct_salt_hydrated = True
        return self._cached_nct_salt

    async def _issue_privacy_token(self, jid: str, timestamp_s: int) -> None:
        node = build_privacy_token_iq_node(
            BuildPrivacyTokenIqInput(jid=jid, timestamp_s=timestamp_s)
        )
        await self._runtime.query_with_context("issue-privacy-token", node)


__all__ = [
    "CsTokenGenerator",
    "ParsedPrivacyToken",
    "WaTrustedContactTokenConfig",
    "WaTrustedContactTokenCoordinator",
    "WaTrustedContactTokenRuntime",
    "clamp_duration",
    "compute_bucket",
    "is_token_expired",
    "should_send_new_token",
    "token_expiration_cutoff_s",
]
