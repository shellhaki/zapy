"""Passive post-connect tasks coordinator (mirrors ``WaPassiveTasksCoordinator``)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from zapy._auth.types import WaAuthCredentials
from zapy._infra.log import Logger
from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES
from zapy._signal.api.constants import (
    SIGNAL_SIGNED_PREKEY_ROTATION_INTERVAL_MS,
    SIGNAL_SIGNED_PREKEY_SERVER_ERROR_BACKOFF_MS,
    SIGNAL_UPLOAD_PREKEYS_COUNT,
)
from zapy._signal.api.digest_sync import (
    SignalDigestPrefetchedLocalKeyBundle,
    SignalDigestValidationResult,
)
from zapy._signal.api.prekeys import (
    build_pre_key_upload_iq,
    parse_pre_key_upload_failure,
)
from zapy._signal.api.rotate_key import SignalRotateKeyResult
from zapy._signal.registration.keygen import generate_pre_key_pair
from zapy._store.contracts.pre_key import WaPreKeyStore
from zapy._store.contracts.signal import WaSignalStore
from zapy._transport.node.builders.passive import build_passive_mode_iq_node
from zapy._transport.types import BinaryNode
from zapy._util.primitives import to_error


@dataclass(frozen=True, slots=True)
class WaPassiveQueryOptions:
    """Extra routing flags for a passive-tasks IQ (verbatim ``useSystemId``)."""

    use_system_id: bool = False


class WaPassiveTasksRuntime(Protocol):
    """Transport callbacks the coordinator needs (mirrors the TS runtime)."""

    async def query_with_context(
        self,
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
        options: WaPassiveQueryOptions | None = None,
    ) -> BinaryNode: ...

    def get_current_credentials(self) -> WaAuthCredentials | None: ...

    async def persist_server_has_pre_keys(self, value: bool) -> None: ...

    async def send_node_direct(self, node: BinaryNode) -> None: ...

    def take_dangling_receipts(self) -> Sequence[BinaryNode]: ...

    def requeue_dangling_receipt(self, node: BinaryNode) -> None: ...

    def should_queue_dangling_receipt(
        self, node: BinaryNode, error: Exception
    ) -> bool: ...

    def sync_ab_props(self) -> None: ...

    async def send_initial_presence(self) -> None: ...


class WaPassiveDigestSync(Protocol):
    """Digest validation surface ``WaPassiveTasksCoordinator`` consumes."""

    async def validate_local_key_bundle(
        self,
        prefetched: SignalDigestPrefetchedLocalKeyBundle | None = None,
    ) -> SignalDigestValidationResult: ...


class WaPassiveRotateKey(Protocol):
    """Signed-pre-key rotation surface ``WaPassiveTasksCoordinator`` consumes."""

    async def rotate_signed_pre_key(
        self, timeout_ms: float | None = None
    ) -> SignalRotateKeyResult: ...


class WaPassiveAppStateSync(Protocol):
    """Initial-sync-key surface ``WaPassiveTasksCoordinator`` consumes."""

    async def ensure_initial_sync_key(self) -> object: ...


class WaPassiveTasksCoordinator:
    """Runs the fire-and-forget post-connect pipeline (prekeys, digest, receipts)."""

    def __init__(
        self,
        *,
        logger: Logger,
        signal_store: WaSignalStore,
        pre_key_store: WaPreKeyStore,
        signal_digest_sync: WaPassiveDigestSync,
        signal_rotate_key: WaPassiveRotateKey,
        runtime: WaPassiveTasksRuntime,
        signed_pre_key_rotation_interval_ms: int | None = None,
        signed_pre_key_server_error_backoff_ms: int | None = None,
        mobile_primary: Callable[[], bool] | None = None,
        app_state_sync: WaPassiveAppStateSync | None = None,
    ) -> None:
        self._logger = logger
        self._signal_store = signal_store
        self._pre_key_store = pre_key_store
        self._signal_digest_sync = signal_digest_sync
        self._signal_rotate_key = signal_rotate_key
        self._signed_pre_key_rotation_interval_ms = (
            signed_pre_key_rotation_interval_ms
            if signed_pre_key_rotation_interval_ms is not None
            else SIGNAL_SIGNED_PREKEY_ROTATION_INTERVAL_MS
        )
        self._signed_pre_key_server_error_backoff_ms = (
            signed_pre_key_server_error_backoff_ms
            if signed_pre_key_server_error_backoff_ms is not None
            else SIGNAL_SIGNED_PREKEY_SERVER_ERROR_BACKOFF_MS
        )
        self._runtime = runtime
        self._mobile_primary = (
            mobile_primary if mobile_primary is not None else (lambda: False)
        )
        self._app_state_sync = app_state_sync
        self._passive_tasks_future: asyncio.Task[None] | None = None

    def start_passive_tasks_after_connect(self) -> None:
        """Kick off the post-connect pipeline unless one is already running."""
        if self._passive_tasks_future is not None:
            self._logger.trace("passive connect tasks already running")
            return

        async def _run() -> None:
            try:
                await self._run_passive_tasks_after_connect()
            except Exception as error:
                normalized = to_error(error)
                message = str(normalized.args[0]) if normalized.args else ""
                self._logger.warn("passive connect tasks failed", {"message": message})
            finally:
                self._passive_tasks_future = None

        self._passive_tasks_future = asyncio.get_running_loop().create_task(_run())

    async def handle_pre_key_low_notification(self) -> None:
        """Mark the server as out of prekeys and upload a fresh batch."""
        await asyncio.gather(
            self._pre_key_store.set_server_has_pre_keys(False),
            self._runtime.persist_server_has_pre_keys(False),
        )
        await self._upload_pre_keys_if_missing(False)

    async def handle_digest_notification(self) -> None:
        """Re-validate the digest and recover prekeys when it no longer matches."""
        await self._validate_digest_and_recover_pre_keys()

    def reset_in_flight_state(self) -> None:
        """Note a requested reset while a run is still in flight (trace only)."""
        if self._passive_tasks_future is None:
            return
        self._logger.trace(
            "passive connect tasks reset requested while run is still in-flight"
        )

    async def _run_passive_tasks_after_connect(self) -> None:
        credentials = self._runtime.get_current_credentials()
        if credentials is None or not credentials.me_jid:
            self._logger.trace(
                "passive connect tasks skipped: session is not registered"
            )
            return

        self._runtime.sync_ab_props()

        if self._mobile_primary() and self._app_state_sync is not None:
            try:
                await self._app_state_sync.ensure_initial_sync_key()
            except Exception as error:
                normalized = to_error(error)
                message = str(normalized.args[0]) if normalized.args else ""
                self._logger.warn(
                    "app-state initial key generation failed", {"message": message}
                )

        try:
            await self._runtime.send_initial_presence()
        except Exception as error:
            normalized = to_error(error)
            message = str(normalized.args[0]) if normalized.args else ""
            self._logger.warn("initial presence send failed", {"message": message})

        (
            registration_info,
            signed_pre_key,
            server_has_pre_keys,
            rotation_ts,
        ) = await asyncio.gather(
            self._signal_store.get_registration_info(),
            self._signal_store.get_signed_pre_key(),
            self._pre_key_store.get_server_has_pre_keys(),
            self._signal_store.get_signed_pre_key_rotation_ts(),
        )
        prefetched: SignalDigestPrefetchedLocalKeyBundle | None = (
            SignalDigestPrefetchedLocalKeyBundle(
                registration_info=registration_info,
                signed_pre_key=signed_pre_key,
            )
            if registration_info is not None and signed_pre_key is not None
            else None
        )
        await self._upload_pre_keys_if_missing(server_has_pre_keys, prefetched)
        await self._validate_digest_and_recover_pre_keys(prefetched)
        await self._rotate_signed_pre_key_if_due(rotation_ts)
        await self._flush_dangling_receipts()
        await self._send_active_mode_iq()

    async def _send_active_mode_iq(self) -> None:
        try:
            await self._runtime.query_with_context(
                "passive.active",
                build_passive_mode_iq_node("active"),
                float(_defaults.IQ_TIMEOUT_MS),
            )
        except Exception as error:
            normalized = to_error(error)
            message = str(normalized.args[0]) if normalized.args else ""
            self._logger.warn("passive active iq failed", {"message": message})

    async def _validate_digest_and_recover_pre_keys(
        self,
        prefetched: SignalDigestPrefetchedLocalKeyBundle | None = None,
    ) -> None:
        try:
            validation: SignalDigestValidationResult = (
                await self._signal_digest_sync.validate_local_key_bundle(prefetched)
            )
            if validation.valid:
                self._logger.debug(
                    "signal digest validated",
                    {"preKeyCount": validation.pre_key_count},
                )
                return
            self._logger.warn(
                "signal digest validation failed",
                {
                    "reason": validation.reason,
                    "shouldReupload": validation.should_reupload,
                    "preKeyCount": validation.pre_key_count,
                },
            )
            if not validation.should_reupload:
                return
            await asyncio.gather(
                self._pre_key_store.set_server_has_pre_keys(False),
                self._runtime.persist_server_has_pre_keys(False),
            )
            await self._upload_pre_keys_if_missing(False, prefetched)
        except Exception as error:
            normalized = to_error(error)
            message = str(normalized.args[0]) if normalized.args else ""
            self._logger.warn(
                "signal digest validation failed with exception", {"message": message}
            )

    async def _upload_pre_keys_if_missing(
        self,
        server_has_pre_keys_hint: bool | None = None,
        prefetched: SignalDigestPrefetchedLocalKeyBundle | None = None,
    ) -> None:
        if server_has_pre_keys_hint is None:
            server_has_pre_keys = await self._pre_key_store.get_server_has_pre_keys()
        else:
            server_has_pre_keys = server_has_pre_keys_hint
        if server_has_pre_keys:
            self._logger.trace("prekey upload skipped: server already has prekeys")
            return
        resolved = (
            prefetched
            if prefetched is not None
            else await self._resolve_local_key_bundle()
        )
        if resolved is None:
            self._logger.warn("prekey upload skipped: registration info is missing")
            return
        pre_keys = await self._pre_key_store.get_or_gen_pre_keys(
            SIGNAL_UPLOAD_PREKEYS_COUNT, generate_pre_key_pair
        )
        if len(pre_keys) == 0:
            raise ValueError("no prekey available for upload")
        last_pre_key_id = pre_keys[-1].key_id
        upload_node = build_pre_key_upload_iq(
            resolved.registration_info, resolved.signed_pre_key, list(pre_keys)
        )
        response = await self._runtime.query_with_context(
            "prekeys.upload",
            upload_node,
            float(_defaults.IQ_TIMEOUT_MS),
            {"count": len(pre_keys), "lastPreKeyId": last_pre_key_id},
            WaPassiveQueryOptions(use_system_id=True)
            if self._mobile_primary()
            else None,
        )
        if response.attrs.get("type") == WA_IQ_TYPES["RESULT"]:
            await self._pre_key_store.mark_key_as_uploaded(last_pre_key_id)
            await asyncio.gather(
                self._pre_key_store.set_server_has_pre_keys(True),
                self._runtime.persist_server_has_pre_keys(True),
            )
            self._logger.info(
                "uploaded prekeys to server",
                {"count": len(pre_keys), "lastPreKeyId": last_pre_key_id},
            )
            return
        failure = parse_pre_key_upload_failure(response)
        self._logger.warn(
            "upload prekeys failed",
            {
                "count": len(pre_keys),
                "lastPreKeyId": last_pre_key_id,
                "errorCode": failure.error_code,
                "errorText": failure.error_text,
            },
        )

    async def _rotate_signed_pre_key_if_due(self, rotation_ts_hint: int | None) -> None:
        # The TS original re-reads the stamp when the hint is `undefined`;
        # this private method has a single call site that always passes the
        # gathered value, so the hint is required here.
        try:
            now_ms = int(time.time() * 1000)
            last_rotation_ts = rotation_ts_hint
            if last_rotation_ts is None:
                await self._signal_store.set_signed_pre_key_rotation_ts(now_ms)
                self._logger.trace("signal rotate key skipped on first run")
                return
            elapsed_ms = now_ms - last_rotation_ts
            if elapsed_ms < self._signed_pre_key_rotation_interval_ms:
                self._logger.trace(
                    "signal rotate key skipped: interval not reached",
                    {
                        "remainingMs": self._signed_pre_key_rotation_interval_ms
                        - elapsed_ms
                    },
                )
                return
            result = await self._signal_rotate_key.rotate_signed_pre_key()
            next_rotation_ts = self._resolve_rotation_timestamp(
                now_ms, result.error_code
            )
            await self._signal_store.set_signed_pre_key_rotation_ts(next_rotation_ts)
            if result.should_digest_key:
                await self._validate_digest_and_recover_pre_keys()
        except Exception as error:
            normalized = to_error(error)
            message = str(normalized.args[0]) if normalized.args else ""
            self._logger.warn("signal rotate key failed", {"message": message})

    async def _resolve_local_key_bundle(
        self,
    ) -> SignalDigestPrefetchedLocalKeyBundle | None:
        registration_info, signed_pre_key = await asyncio.gather(
            self._signal_store.get_registration_info(),
            self._signal_store.get_signed_pre_key(),
        )
        if registration_info is None or signed_pre_key is None:
            return None
        return SignalDigestPrefetchedLocalKeyBundle(
            registration_info=registration_info, signed_pre_key=signed_pre_key
        )

    def _resolve_rotation_timestamp(self, now_ms: int, error_code: int | None) -> int:
        if error_code is not None and error_code >= 500:
            retry_in_ms = min(
                self._signed_pre_key_server_error_backoff_ms,
                self._signed_pre_key_rotation_interval_ms,
            )
            self._logger.warn(
                "signal rotate key scheduled with server error backoff",
                {"errorCode": error_code, "retryInMs": retry_in_ms},
            )
            return now_ms - self._signed_pre_key_rotation_interval_ms + retry_in_ms
        return now_ms

    async def _flush_dangling_receipts(self) -> None:
        pending = list(self._runtime.take_dangling_receipts())
        if not pending:
            return
        self._logger.info("flushing dangling receipts", {"count": len(pending)})
        cursor = 0
        while cursor < len(pending):
            batch_end = min(cursor + 4, len(pending))
            results = await asyncio.gather(
                *(
                    self._runtime.send_node_direct(pending[i])
                    for i in range(cursor, batch_end)
                ),
                return_exceptions=True,
            )
            transient_count = 0
            for offset, result in enumerate(results):
                if not isinstance(result, BaseException):
                    continue
                node = pending[cursor + offset]
                normalized = to_error(result)
                if self._runtime.should_queue_dangling_receipt(node, normalized):
                    self._runtime.requeue_dangling_receipt(node)
                    transient_count += 1
                else:
                    message = str(normalized.args[0]) if normalized.args else ""
                    self._logger.warn(
                        "dropping dangling receipt due non-retryable send error",
                        {
                            "id": node.attrs.get("id"),
                            "to": node.attrs.get("to"),
                            "message": message,
                        },
                    )
            if transient_count > 0:
                for i in range(batch_end, len(pending)):
                    self._runtime.requeue_dangling_receipt(pending[i])
                self._logger.warn(
                    "stopped dangling receipt flush due transient send error",
                    {"remaining": transient_count + (len(pending) - batch_end)},
                )
                return
            cursor = batch_end
        self._logger.info("dangling receipts flushed")


__all__ = [
    "WaPassiveAppStateSync",
    "WaPassiveDigestSync",
    "WaPassiveQueryOptions",
    "WaPassiveRotateKey",
    "WaPassiveTasksCoordinator",
    "WaPassiveTasksRuntime",
]
