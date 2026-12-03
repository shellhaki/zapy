"""App-state synchronization client (mirrors ``WaAppStateSyncClient.ts``).

Owns the sync key inventory, processes snapshots/patches, encrypts pending
mutations, and persists the resulting collection state in the
:class:`WaAppStateStore`.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from zapy._appstate.constants import (
    APP_STATE_DEFAULT_COLLECTION_VERSION,
    APP_STATE_DEFAULT_COLLECTIONS,
    APP_STATE_EMPTY_LT_HASH,
    WA_APP_STATE_COLLECTION_STATES,
)
from zapy._appstate.crypto.app_state_crypto import (
    WaAppStateCrypto,
    WaAppStateDecryptedMutation,
)
from zapy._appstate.parsers.response_parser import (
    CollectionResponsePayload,
    parse_sync_response,
)
from zapy._appstate.types import (
    OnMissingKeys,
    WaAppStateCollectionSyncResult,
    WaAppStateMissingKeyError,
    WaAppStateMissingKeysEvent,
    WaAppStateMutation,
    WaAppStateMutationInput,
    WaAppStateSyncKey,
    WaAppStateSyncOptions,
    WaAppStateSyncResult,
)
from zapy._crypto.core.random import random_bytes, random_int
from zapy._infra.log import Logger
from zapy._message.messaging import ServerClock
from zapy._proto import WAProto_pb2
from zapy._protocol.defaults import HOST_DOMAIN
from zapy._protocol.jid import normalize_device_jid, parse_signal_address_from_jid
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._store.contracts.appstate import (
    WaAppStateCollectionStateUpdate,
    WaAppStateStore,
)
from zapy._transport.node.query import assert_iq_result
from zapy._transport.types import BinaryNode
from zapy._util.bytes import bytes_to_hex, decode_proto_bytes, uint8_timing_safe_equal
from zapy._util.primitives import to_error

# Verbatim ``src/protocol/defaults.ts`` (the full ``WA_DEFAULTS`` table lands
# with the protocol layer).
APP_STATE_SYNC_TIMEOUT_MS: float = 30_000

_MAX_SAFE_INTEGER = 2**53 - 1
_MAX_SYNC_ITERATIONS = 5


@dataclass(frozen=True, slots=True)
class IncomingAppStateKeyEventContext:
    """Message-key context for incoming app-state key protocol messages."""

    remote_jid: str | None = None
    id: str | None = None
    participant: str | None = None
    sender_device: int = 0


@dataclass
class _SyncCollectionState:
    """Mutable per-collection sync state held for one sync round."""

    initialized: bool = False
    version: int = APP_STATE_DEFAULT_COLLECTION_VERSION
    hash: bytes = APP_STATE_EMPTY_LT_HASH
    index_value_map: dict[str, bytes] = field(default_factory=dict)


@dataclass
class _OutgoingPatchContext:
    collection: str
    patch_version: int
    next_hash: bytes
    next_index_value_map: dict[str, bytes]


@dataclass(frozen=True, slots=True)
class _MacMutation:
    operation: int
    index_mac: bytes
    value_mac: bytes


@dataclass
class _DecryptedPatchMutation:
    collection: str
    operation: str
    source: str
    operation_code: int
    index: str
    value: Any | None
    version: int
    index_mac: bytes
    value_mac: bytes
    key_id: bytes
    timestamp: int


@dataclass
class _CollectionOutcome:
    collection: str
    should_refetch: bool
    state_changed: bool
    result: WaAppStateCollectionSyncResult
    missing_key_id: bytes | None = None


@dataclass
class _SyncContext:
    keys: dict[str, bytes | None] = field(default_factory=dict)
    collections: dict[str, _SyncCollectionState] = field(default_factory=dict)
    dirty_collections: set[str] = field(default_factory=set)


def _normalize_proto_long(value: Any, field: str) -> int:
    """Coerce a protobuf long-ish value to a safe int (``None`` means ``0``)."""
    if value is None:
        return 0
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"invalid {field}: invalid long numeric value: {value}")
    if abs(value) > _MAX_SAFE_INTEGER:
        raise ValueError(f"invalid {field}: invalid long numeric value: {value}")
    return value


def _coerce_sync_key(raw: Any) -> WaAppStateSyncKey:
    """View a store key record as the canonical :class:`WaAppStateSyncKey`."""
    if isinstance(raw, WaAppStateSyncKey):
        return raw
    return WaAppStateSyncKey(
        key_id=bytes(raw.key_id),
        key_data=bytes(raw.key_data),
        timestamp=int(raw.timestamp),
        fingerprint=raw.fingerprint,
    )


def _apply_device_to_jid(user_jid: str, device: int | None) -> str:
    """Append ``:device`` to a bare user JID (mirrors ``applyDeviceToJid``)."""
    if not device:
        return user_jid
    user, server, _current = parse_signal_address_from_jid(user_jid)
    return f"{user}:{device}@{server or HOST_DOMAIN}"


class WaAppStateSyncClient:
    """App-state sync client: key inventory, snapshots/patches, and pending
    mutation uploads persisted through the :class:`WaAppStateStore`."""

    def __init__(
        self,
        *,
        logger: Logger,
        query: Callable[[BinaryNode, float], Awaitable[BinaryNode]],
        store: WaAppStateStore,
        server_clock: ServerClock,
        get_current_me_jid: Callable[[], str | None] | None = None,
        host_domain: str | None = None,
        default_timeout_ms: float | None = None,
        on_missing_keys: OnMissingKeys | None = None,
        is_own_account_device: Callable[[str], bool] | None = None,
        send_key_share: (
            Callable[
                [str, Sequence[WaAppStateSyncKey], Sequence[bytes]],
                Awaitable[None],
            ]
            | None
        ) = None,
        trigger_sync: Callable[[], Awaitable[None]] | None = None,
        mobile_primary: Callable[[], bool] | None = None,
        skip_mac_verification: bool = False,
    ) -> None:
        self._logger = logger
        self._query = query
        self._store = store
        self._server_clock = server_clock
        self._get_current_me_jid = get_current_me_jid
        self._host_domain = host_domain or HOST_DOMAIN
        self._default_timeout_ms = (
            default_timeout_ms
            if default_timeout_ms is not None
            else APP_STATE_SYNC_TIMEOUT_MS
        )
        self._on_missing_keys = on_missing_keys
        self._is_own_account_device = is_own_account_device
        self._send_key_share = send_key_share
        self._trigger_sync = trigger_sync
        self._mobile_primary = mobile_primary or (lambda: False)
        self._crypto = WaAppStateCrypto(None, skip_mac_verification is True)
        self._sync_context: _SyncContext | None = None
        self._sync_task: asyncio.Task[WaAppStateSyncResult] | None = None

    async def ensure_initial_sync_key(self) -> WaAppStateSyncKey:
        """Return the active sync key, minting and persisting one when empty.

        The key id mirrors the primary device layout: 2 big-endian bytes of
        device id followed by a 4 big-endian byte epoch.
        """
        existing = await self._store.get_active_sync_key()
        if existing is not None:
            return _coerce_sync_key(existing)
        device_id = self._resolve_device_index() or 0
        epoch = random_int(1, 65_537)
        key_id = bytes(
            [
                (device_id >> 8) & 0xFF,
                device_id & 0xFF,
                (epoch >> 24) & 0xFF,
                (epoch >> 16) & 0xFF,
                (epoch >> 8) & 0xFF,
                epoch & 0xFF,
            ]
        )
        key_data = random_bytes(32)
        raw_id = random_int(0, 0xFFFF_FFFF)
        key = WaAppStateSyncKey(
            key_id=key_id,
            key_data=key_data,
            timestamp=self._server_clock.now_ms(),
            fingerprint=WAProto_pb2.Message.AppStateSyncKeyFingerprint(
                rawId=raw_id, currentIndex=0, deviceIndexes=[0]
            ),
        )
        await self._store.upsert_sync_keys([key])
        self._crypto.clear_cache()
        self._logger.info(
            "app-state initial sync key generated (mobile primary)",
            {"keyId": bytes_to_hex(key_id), "epoch": epoch, "rawId": raw_id},
        )
        return key

    async def import_sync_keys(self, keys: Sequence[WaAppStateSyncKey]) -> int:
        """Import peer-shared sync keys; return the count actually added."""
        self._logger.debug("app-state importing sync keys", {"count": len(keys)})
        inserted = await self._store.upsert_sync_keys(keys)
        if inserted > 0:
            self._crypto.clear_cache()
            self._logger.info("app-state sync keys persisted", {"inserted": inserted})
        return inserted

    async def handle_incoming_key_share(
        self,
        context: IncomingAppStateKeyEventContext,
        protocol_message: Any,
    ) -> None:
        """Handle an ``AppStateSyncKeyShare`` protocol message."""
        log = self._logger.child({"id": context.id, "from": context.remote_jid})
        has_share = False
        try:
            has_share = bool(protocol_message.HasField("appStateSyncKeyShare"))
        except (ValueError, AttributeError):
            has_share = False
        share = protocol_message.appStateSyncKeyShare if has_share else None
        if share is None:
            log.warn("incoming app-state key share protocol message without payload")
            return
        try:
            imported = await self.import_sync_key_share(share)
            log.info(
                "imported app-state sync key share from protocol message",
                {"imported": imported},
            )
            if imported > 0 and self._trigger_sync is not None:
                trigger_sync = self._trigger_sync
                task_log = log

                async def _run_trigger() -> None:
                    try:
                        await trigger_sync()
                    except Exception as error:
                        task_log.warn(
                            "failed to sync app-state after key share import",
                            {"message": str(to_error(error))},
                        )

                asyncio.get_running_loop().create_task(_run_trigger())
        except Exception as error:
            log.warn(
                "failed to import app-state sync key share from protocol message",
                {"message": str(to_error(error))},
            )

    async def handle_incoming_key_request(
        self,
        context: IncomingAppStateKeyEventContext,
        protocol_message: Any,
    ) -> None:
        """Handle an ``AppStateSyncKeyRequest`` protocol message."""
        log = self._logger.child({"id": context.id, "from": context.remote_jid})
        has_request = False
        try:
            has_request = bool(protocol_message.HasField("appStateSyncKeyRequest"))
        except (ValueError, AttributeError):
            has_request = False
        request = protocol_message.appStateSyncKeyRequest if has_request else None
        if request is None:
            log.warn("incoming app-state key request protocol message without payload")
            return

        sender_jid = context.participant or context.remote_jid
        if not sender_jid:
            log.warn("incoming app-state key request missing sender jid")
            return

        try:
            requester_raw = _apply_device_to_jid(sender_jid, context.sender_device)
            requester_device_jid = normalize_device_jid(requester_raw)
        except Exception as error:
            log.warn(
                "incoming app-state key request has malformed sender jid",
                {"senderJid": sender_jid, "message": str(to_error(error))},
            )
            return

        device_log = log.child({"to": requester_device_jid})
        if self._is_own_account_device is not None and not self._is_own_account_device(
            requester_device_jid
        ):
            device_log.warn(
                "incoming app-state key request ignored: sender is not own account"
            )
            return

        requested_key_ids = self._extract_key_request_ids(request)
        if not requested_key_ids:
            device_log.warn("incoming app-state key request has no valid key ids")
            return

        if self._send_key_share is None:
            device_log.warn(
                "incoming app-state key request received but no sendKeyShare wired"
            )
            return

        requested_keys = await self._store.get_sync_keys_batch(requested_key_ids)
        available_keys: list[WaAppStateSyncKey] = []
        missing_key_ids: list[bytes] = []
        for index, key in enumerate(requested_keys):
            if key is not None:
                available_keys.append(_coerce_sync_key(key))
            else:
                missing_key_ids.append(requested_key_ids[index])

        try:
            await self._send_key_share(
                requester_device_jid, available_keys, missing_key_ids
            )
            device_log.info(
                "responded to app-state key request",
                {
                    "requested": len(requested_key_ids),
                    "shared": len(available_keys),
                    "missing": len(missing_key_ids),
                },
            )
        except Exception as error:
            device_log.warn(
                "failed to respond to app-state key request",
                {
                    "requested": len(requested_key_ids),
                    "shared": len(available_keys),
                    "missing": len(missing_key_ids),
                    "message": str(to_error(error)),
                },
            )

    def _extract_key_request_ids(self, request: Any) -> list[bytes]:
        deduped: dict[str, bytes] = {}
        for key in request.keyIds or []:
            try:
                raw = key.keyId if key.HasField("keyId") else None
                key_id = decode_proto_bytes(
                    raw, "appStateSyncKeyRequest.keyIds[].keyId"
                )
                key_hex = bytes_to_hex(key_id)
                if key_hex in deduped:
                    continue
                deduped[key_hex] = key_id
            except Exception as error:
                self._logger.trace(
                    "ignoring malformed app-state key id request entry",
                    {"message": str(to_error(error))},
                )
        return list(deduped.values())

    async def import_sync_key_share(self, share: Any) -> int:
        """Import the keys from a decoded ``AppStateSyncKeyShare`` message."""
        keys: list[WaAppStateSyncKey] = []
        for item in share.keys or []:
            key_id = decode_proto_bytes(
                item.keyId.keyId if item.HasField("keyId") else None,
                "appStateSyncKeyShare.keys[].keyId.keyId",
            )
            has_data = item.HasField("keyData") if hasattr(item, "HasField") else True
            key_data_raw = item.keyData.keyData if has_data else b""
            if not key_data_raw:
                self._logger.debug(
                    "app-state sync key share entry missing key data",
                    {"keyId": bytes_to_hex(key_id)},
                )
                continue
            key_data = decode_proto_bytes(
                key_data_raw, "appStateSyncKeyShare.keys[].keyData.keyData"
            )
            timestamp_raw = item.keyData.timestamp if has_data else None
            keys.append(
                WaAppStateSyncKey(
                    key_id=key_id,
                    key_data=key_data,
                    timestamp=(
                        self._server_clock.now_ms()
                        if timestamp_raw is None
                        else _normalize_proto_long(
                            timestamp_raw,
                            "appStateSyncKeyShare.keys[].keyData.timestamp",
                        )
                    ),
                    fingerprint=(
                        item.keyData.fingerprint
                        if has_data and item.keyData.HasField("fingerprint")
                        else None
                    ),
                )
            )
        return await self.import_sync_keys(keys)

    async def sync(
        self, options: WaAppStateSyncOptions | None = None
    ) -> WaAppStateSyncResult:
        """Run one app-state sync round. Concurrent calls join the in-flight run."""
        if self._sync_task is not None and not self._sync_task.done():
            self._logger.debug("app-state sync already in flight, joining existing run")
            return await self._sync_task
        task = asyncio.get_running_loop().create_task(
            self._sync_once(options or WaAppStateSyncOptions())
        )
        self._sync_task = task
        try:
            return await task
        finally:
            if self._sync_task is task:
                self._sync_task = None

    async def _sync_once(self, options: WaAppStateSyncOptions) -> WaAppStateSyncResult:
        context = _SyncContext()
        self._sync_context = context
        collections = list(
            dict.fromkeys(options.collections or APP_STATE_DEFAULT_COLLECTIONS)
        )
        try:
            initial_states = await self._store.get_collection_states(collections)
            for index, collection in enumerate(collections):
                state = initial_states[index]
                context.collections[collection] = _SyncCollectionState(
                    initialized=state.initialized,
                    version=state.version,
                    hash=bytes(state.hash),
                    index_value_map=dict(state.index_value_map),
                )

            self._logger.debug(
                "app-state sync start",
                {
                    "collections": len(collections),
                    "pendingMutations": len(options.pending_mutations or ()),
                },
            )
            pending_by_collection = self._group_pending_mutations(
                options.pending_mutations or ()
            )
            result_map: dict[str, WaAppStateCollectionSyncResult] = {}
            state_changed = False
            collections_to_sync = list(collections)
            missing_keys_handler = options.on_missing_keys or self._on_missing_keys
            sync_iteration = 0

            while collections_to_sync:
                sync_iteration += 1
                if sync_iteration > _MAX_SYNC_ITERATIONS:
                    self._logger.warn(
                        "app-state sync reached max iterations",
                        {
                            "maxSyncIterations": _MAX_SYNC_ITERATIONS,
                            "remainingCollections": collections_to_sync,
                        },
                    )
                    for collection in collections_to_sync:
                        result_map[collection] = WaAppStateCollectionSyncResult(
                            collection=collection,
                            state=WA_APP_STATE_COLLECTION_STATES["ERROR_RETRY"],
                        )
                    break

                round_result = await self._sync_collections_round(
                    collections_to_sync, pending_by_collection, options
                )
                state_changed = state_changed or round_result["state_changed"]
                for result in round_result["results"]:
                    result_map[result.collection] = result
                if (
                    missing_keys_handler is not None
                    and round_result["missing_key_ids"]
                    and round_result["blocked_collections"]
                ):
                    await self._notify_missing_keys(
                        on_missing_keys=missing_keys_handler,
                        key_ids=round_result["missing_key_ids"],
                        collections=round_result["blocked_collections"],
                    )

                collections_to_sync = list(round_result["collections_to_refetch"])
                if collections_to_sync:
                    self._logger.debug(
                        "app-state scheduling refetch for collections",
                        {
                            "iteration": sync_iteration,
                            "collections": collections_to_sync,
                        },
                    )

            if state_changed and context.dirty_collections:
                await self._persist_collection_updates()
                self._logger.debug("app-state sync persisted updated state")

            ordered_results = [
                result_map.get(
                    collection,
                    WaAppStateCollectionSyncResult(
                        collection=collection,
                        state=WA_APP_STATE_COLLECTION_STATES["ERROR_RETRY"],
                    ),
                )
                for collection in collections
            ]

            self._logger.debug(
                "app-state sync finished",
                {"collections": len(ordered_results), "stateChanged": state_changed},
            )
            return WaAppStateSyncResult(collections=ordered_results)
        finally:
            if self._sync_context is context:
                self._sync_context = None

    async def _sync_collections_round(
        self,
        collections: Sequence[str],
        pending_by_collection: Mapping[str, Sequence[WaAppStateMutationInput]],
        options: WaAppStateSyncOptions,
    ) -> dict[str, Any]:
        active_raw = await self._store.get_active_sync_key()
        active_sync_key = (
            _coerce_sync_key(active_raw) if active_raw is not None else None
        )
        requests = [
            await self._build_collection_sync_request(
                collection, pending_by_collection, active_sync_key
            )
            for collection in collections
        ]
        collection_nodes: list[BinaryNode] = []
        outgoing_contexts: dict[str, _OutgoingPatchContext] = {}
        skipped_upload_collections: set[str] = set()
        for request in requests:
            collection_nodes.append(request["node"])
            if request["outgoing_context"] is not None:
                outgoing_contexts[request["collection"]] = request["outgoing_context"]
            if request["skipped_upload"]:
                skipped_upload_collections.add(request["collection"])
        iq_node = self._build_sync_iq_node(collection_nodes)
        payload_by_collection = await self._fetch_sync_payload_by_collection(
            iq_node, options.timeout_ms or self._default_timeout_ms
        )
        outcomes = [
            await self._process_collection_round(
                collection=collection,
                payload_by_collection=payload_by_collection,
                pending_by_collection=pending_by_collection,
                options=options,
                outgoing_contexts=outgoing_contexts,
                skipped_upload_collections=skipped_upload_collections,
            )
            for collection in collections
        ]
        results: list[WaAppStateCollectionSyncResult] = []
        collections_to_refetch: list[str] = []
        blocked_collections: list[str] = []
        missing_key_ids: list[bytes] = []
        missing_key_hexes: set[str] = set()
        state_changed = False
        for entry in outcomes:
            results.append(entry.result)
            if entry.should_refetch:
                collections_to_refetch.append(entry.collection)
            if entry.state_changed:
                state_changed = True
            if entry.result.state == WA_APP_STATE_COLLECTION_STATES["BLOCKED"]:
                blocked_collections.append(entry.collection)
            if entry.missing_key_id is not None:
                key_hex = bytes_to_hex(entry.missing_key_id)
                if key_hex not in missing_key_hexes:
                    missing_key_hexes.add(key_hex)
                    missing_key_ids.append(entry.missing_key_id)
        return {
            "results": results,
            "collections_to_refetch": collections_to_refetch,
            "state_changed": state_changed,
            "missing_key_ids": missing_key_ids,
            "blocked_collections": blocked_collections,
        }

    async def _build_collection_sync_request(
        self,
        collection: str,
        pending_by_collection: Mapping[str, Sequence[WaAppStateMutationInput]],
        active_sync_key: WaAppStateSyncKey | None,
    ) -> dict[str, Any]:
        collection_state = await self._get_collection_state(collection)
        has_persisted_state = collection_state.initialized
        request_snapshot = not self._mobile_primary() and not has_persisted_state
        attrs: dict[str, str] = {
            "name": collection,
            "version": str(
                collection_state.version
                if has_persisted_state
                else APP_STATE_DEFAULT_COLLECTION_VERSION
            ),
            "return_snapshot": "true" if request_snapshot else "false",
        }

        children: list[BinaryNode] = []
        pending_mutations = list(pending_by_collection.get(collection, ()))
        outgoing_context: _OutgoingPatchContext | None = None
        skipped_upload = False
        if pending_mutations:
            if not has_persisted_state and not self._mobile_primary():
                skipped_upload = True
                self._logger.debug(
                    "app-state skipped outgoing patch upload until snapshot bootstrap",
                    {
                        "collection": collection,
                        "pendingMutations": len(pending_mutations),
                    },
                )
            else:
                outgoing = await self._build_outgoing_patch(
                    collection, collection_state, pending_mutations, active_sync_key
                )
                outgoing_context = outgoing["context"]
                children.append(
                    BinaryNode(
                        tag=WA_NODE_TAGS["PATCH"],
                        attrs={},
                        content=outgoing["encoded_patch"],
                    )
                )

        return {
            "collection": collection,
            "outgoing_context": outgoing_context,
            "skipped_upload": skipped_upload,
            "node": BinaryNode(
                tag=WA_NODE_TAGS["COLLECTION"],
                attrs=attrs,
                content=children if children else None,
            ),
        }

    def _build_sync_iq_node(self, collection_nodes: Sequence[BinaryNode]) -> BinaryNode:
        return BinaryNode(
            tag=WA_NODE_TAGS["IQ"],
            attrs={
                "to": self._host_domain,
                "type": WA_IQ_TYPES["SET"],
                "xmlns": WA_XMLNS["APP_STATE_SYNC"],
            },
            content=[
                BinaryNode(
                    tag=WA_NODE_TAGS["SYNC"],
                    attrs={"data_namespace": "3"} if self._mobile_primary() else {},
                    content=list(collection_nodes),
                )
            ],
        )

    async def _fetch_sync_payload_by_collection(
        self, iq_node: BinaryNode, timeout_ms: float
    ) -> dict[str, CollectionResponsePayload]:
        response_node = await self._query(iq_node, timeout_ms)
        self._logger.debug(
            "app-state sync iq response received",
            {"tag": response_node.tag, "type": response_node.attrs.get("type")},
        )
        assert_iq_result(response_node, "app-state sync")
        payloads = parse_sync_response(response_node)
        self._logger.debug("app-state sync payloads parsed", {"count": len(payloads)})
        return {payload.collection: payload for payload in payloads}

    async def _process_collection_round(
        self,
        *,
        collection: str,
        payload_by_collection: Mapping[str, CollectionResponsePayload],
        pending_by_collection: Mapping[str, Sequence[WaAppStateMutationInput]],
        options: WaAppStateSyncOptions,
        outgoing_contexts: Mapping[str, _OutgoingPatchContext],
        skipped_upload_collections: set[str],
    ) -> _CollectionOutcome:
        collection_logger = self._logger.child({"collection": collection})
        payload = payload_by_collection.get(collection)
        should_refetch = False
        collection_state_changed = False

        if payload is None:
            collection_logger.warn("app-state sync response missing collection payload")
            return self._create_collection_outcome(
                collection, WA_APP_STATE_COLLECTION_STATES["ERROR_RETRY"]
            )

        if payload.state in (
            WA_APP_STATE_COLLECTION_STATES["ERROR_FATAL"],
            WA_APP_STATE_COLLECTION_STATES["ERROR_RETRY"],
        ):
            return self._create_collection_outcome(
                collection, payload.state, payload.version
            )

        pending_mutations_count = len(pending_by_collection.get(collection, ()))
        is_conflict = payload.state in (
            WA_APP_STATE_COLLECTION_STATES["CONFLICT"],
            WA_APP_STATE_COLLECTION_STATES["CONFLICT_HAS_MORE"],
        )
        if is_conflict:
            should_refetch = (
                payload.state == WA_APP_STATE_COLLECTION_STATES["CONFLICT_HAS_MORE"]
                or pending_mutations_count > 0
            )

        try:
            applied_mutations: list[WaAppStateMutation] = []
            if payload.snapshot_reference is not None and self._mobile_primary():
                collection_logger.debug(
                    "app-state ignoring server snapshot on primary device"
                )
            elif payload.snapshot_reference is not None:
                downloader = options.download_external_blob
                if downloader is None:
                    raise ValueError(
                        f"snapshot for {payload.collection}"
                        " requires external blob downloader"
                    )
                snapshot_bytes = await downloader(
                    payload.collection, "snapshot", payload.snapshot_reference
                )
                snapshot = self._validate_snapshot(
                    payload.collection,
                    WAProto_pb2.SyncdSnapshot.FromString(snapshot_bytes),
                )
                snapshot_mutations = await self._apply_snapshot(
                    payload.collection, snapshot
                )
                applied_mutations.extend(snapshot_mutations)
                collection_state_changed = True

            if payload.patches:
                ready_patches = await self._resolve_ready_patches(payload, options)
                for ready_patch in ready_patches:
                    patch_mutations = await self._apply_patch(
                        payload.collection, ready_patch
                    )
                    applied_mutations.extend(patch_mutations)
                    collection_state_changed = True
            else:
                outgoing_context = outgoing_contexts.get(payload.collection)
                if (
                    outgoing_context is not None
                    and payload.state == WA_APP_STATE_COLLECTION_STATES["SUCCESS"]
                    and payload.version == outgoing_context.patch_version
                ):
                    self._set_collection_state(
                        payload.collection,
                        outgoing_context.patch_version,
                        outgoing_context.next_hash,
                        outgoing_context.next_index_value_map,
                    )
                    collection_state_changed = True

            current_collection_state = await self._get_collection_state(collection)
            if (
                not current_collection_state.initialized
                and payload.state == WA_APP_STATE_COLLECTION_STATES["SUCCESS"]
            ):
                self._set_collection_state(
                    collection,
                    (
                        payload.version
                        if payload.version is not None
                        else current_collection_state.version
                    ),
                    current_collection_state.hash,
                    dict(current_collection_state.index_value_map),
                )
                collection_state_changed = True

            should_refetch = (
                should_refetch
                or payload.state == WA_APP_STATE_COLLECTION_STATES["SUCCESS_HAS_MORE"]
                or (
                    payload.state == WA_APP_STATE_COLLECTION_STATES["SUCCESS"]
                    and collection in skipped_upload_collections
                )
            )

            if not is_conflict:
                resolved_state = payload.state
            elif payload.state == WA_APP_STATE_COLLECTION_STATES["CONFLICT"]:
                resolved_state = (
                    WA_APP_STATE_COLLECTION_STATES["CONFLICT"]
                    if pending_mutations_count > 0
                    else WA_APP_STATE_COLLECTION_STATES["SUCCESS"]
                )
            else:
                resolved_state = payload.state

            collection_logger.debug(
                "app-state collection processed",
                {
                    "state": resolved_state,
                    "version": payload.version,
                    "appliedMutations": len(applied_mutations),
                },
            )
            return self._create_collection_outcome(
                collection,
                resolved_state,
                payload.version,
                should_refetch,
                collection_state_changed,
                applied_mutations,
            )
        except WaAppStateMissingKeyError as error:
            collection_logger.debug(
                "app-state blocked by missing key", {"message": str(error)}
            )
            return self._create_collection_outcome(
                collection,
                WA_APP_STATE_COLLECTION_STATES["BLOCKED"],
                payload.version,
                should_refetch,
                collection_state_changed,
                None,
                error.key_id,
            )
        except Exception as error:
            collection_logger.debug(
                "app-state collection processing failed",
                {"message": str(to_error(error))},
            )
            return self._create_collection_outcome(
                collection,
                WA_APP_STATE_COLLECTION_STATES["ERROR_RETRY"],
                payload.version,
                True,
                collection_state_changed,
            )

    def _create_collection_outcome(
        self,
        collection: str,
        state: str,
        version: int | None = None,
        should_refetch: bool = False,
        state_changed: bool = False,
        mutations: Sequence[WaAppStateMutation] | None = None,
        missing_key_id: bytes | None = None,
    ) -> _CollectionOutcome:
        return _CollectionOutcome(
            collection=collection,
            should_refetch=should_refetch,
            state_changed=state_changed,
            missing_key_id=missing_key_id,
            result=WaAppStateCollectionSyncResult(
                collection=collection,
                state=state,
                version=version,
                mutations=list(mutations) if mutations is not None else None,
            ),
        )

    async def _notify_missing_keys(
        self,
        *,
        on_missing_keys: OnMissingKeys,
        key_ids: Sequence[bytes],
        collections: Sequence[str],
    ) -> None:
        if not key_ids or not collections:
            return
        key_ids_hex = [bytes_to_hex(key_id) for key_id in key_ids]
        request_logger = self._logger.child(
            {"keys": len(key_ids_hex), "collections": ",".join(collections)}
        )
        request_logger.debug(
            "app-state requesting missing sync keys",
            {"keyIds": ",".join(key_ids_hex)},
        )
        try:
            await on_missing_keys(
                WaAppStateMissingKeysEvent(
                    key_ids=list(key_ids), collections=list(collections)
                )
            )
        except Exception as error:
            request_logger.warn(
                "app-state missing key callback failed",
                {"message": str(to_error(error))},
            )

    async def _resolve_ready_patches(
        self, payload: CollectionResponsePayload, options: WaAppStateSyncOptions
    ) -> list[Any]:
        versions = {
            id(patch): self._parse_collection_patch_version(payload.collection, patch)
            for patch in payload.patches
        }
        sorted_patches = sorted(payload.patches, key=lambda patch: versions[id(patch)])
        ready: list[Any] = []
        for patch in sorted_patches:
            ready_patch = patch
            if not ready_patch.mutations and ready_patch.HasField("externalMutations"):
                downloader = options.download_external_blob
                if downloader is None:
                    raise ValueError(
                        f"external patch for {payload.collection}"
                        " requires external blob downloader"
                    )
                patch_bytes = await downloader(
                    payload.collection, "patch", ready_patch.externalMutations
                )
                decoded_mutations = WAProto_pb2.SyncdMutations.FromString(patch_bytes)
                merged = WAProto_pb2.SyncdPatch()
                merged.CopyFrom(ready_patch)
                del merged.mutations[:]
                merged.mutations.extend(decoded_mutations.mutations)
                merged.ClearField("externalMutations")
                ready_patch = merged
            ready.append(self._validate_patch(payload.collection, ready_patch))
        return ready

    def _validate_snapshot(self, collection: str, snapshot: Any) -> Any:
        if not (snapshot.HasField("version") and snapshot.version.version):
            raise ValueError(f"snapshot for {collection} is missing version")
        if not self._crypto.is_mac_verification_skipped:
            if not snapshot.mac:
                raise ValueError(f"snapshot for {collection} is missing mac")
            if not (snapshot.HasField("keyId") and snapshot.keyId.id):
                raise ValueError(f"snapshot for {collection} is missing keyId")
        return snapshot

    def _parse_collection_patch_version(self, collection: str, patch: Any) -> int:
        parsed = _normalize_proto_long(
            patch.version.version if patch.HasField("version") else None,
            f"patch.version.version ({collection})",
        )
        if parsed <= 0:
            raise ValueError(f"patch for {collection} has invalid version {parsed}")
        return parsed

    def _validate_patch(self, collection: str, patch: Any) -> Any:
        if not (patch.HasField("version") and patch.version.version):
            raise ValueError(f"patch for {collection} is missing version")
        if not self._crypto.is_mac_verification_skipped:
            if not patch.snapshotMac:
                raise ValueError(f"patch for {collection} is missing snapshotMac")
            if not patch.patchMac:
                raise ValueError(f"patch for {collection} is missing patchMac")
            if not (patch.HasField("keyId") and patch.keyId.id):
                raise ValueError(f"patch for {collection} is missing keyId")
        if patch.mutations and patch.HasField("externalMutations"):
            raise ValueError(
                f"patch for {collection} has inline and external mutations together"
            )
        if patch.HasField("exitCode") and patch.exitCode.code != 0:
            raise ValueError(
                f"patch for {collection} has terminal exitCode"
                f" {patch.exitCode.code}: {patch.exitCode.text or ''}"
            )
        return patch

    async def _apply_snapshot(
        self, collection: str, snapshot: Any
    ) -> list[WaAppStateMutation]:
        version = _normalize_proto_long(
            snapshot.version.version if snapshot.HasField("version") else None,
            f"snapshot.version.version ({collection})",
        )
        key_data: bytes | None = None
        if not self._crypto.is_mac_verification_skipped:
            key_id = decode_proto_bytes(
                snapshot.keyId.id if snapshot.HasField("keyId") else None,
                f"snapshot.keyId.id ({collection})",
            )
            key_data = await self._get_key_data(key_id)
            if key_data is None:
                raise WaAppStateMissingKeyError(
                    f"missing snapshot key {bytes_to_hex(key_id)} for {collection}",
                    key_id,
                    collection,
                )

        index_value_map: dict[str, bytes] = {}
        mutations: list[WaAppStateMutation] = []
        decrypted_records = await self._decrypt_snapshot_records(collection, snapshot)
        for decrypted, record_key_id in decrypted_records:
            index_mac_hex = bytes_to_hex(decrypted.index_mac)
            index_value_map[index_mac_hex] = decrypted.value_mac
            timestamp_raw = (
                decrypted.value.timestamp
                if decrypted.value is not None and decrypted.value.HasField("timestamp")
                else None
            )
            mutations.append(
                WaAppStateMutation(
                    collection=collection,
                    operation="set",
                    source="snapshot",
                    index=decrypted.index,
                    value=decrypted.value,
                    version=decrypted.version,
                    index_mac=decrypted.index_mac,
                    value_mac=decrypted.value_mac,
                    key_id=record_key_id,
                    timestamp=_normalize_proto_long(
                        timestamp_raw,
                        f"snapshot.record.value.timestamp ({collection})",
                    ),
                )
            )

        lt_hash_input = list(index_value_map.values())
        lt_hash = self._crypto.lt_hash_add(APP_STATE_EMPTY_LT_HASH, lt_hash_input)
        if key_data is not None:
            expected_snapshot_mac = self._crypto.generate_snapshot_mac(
                key_data, lt_hash, version, collection
            )
            if not uint8_timing_safe_equal(
                expected_snapshot_mac,
                snapshot.mac if snapshot.HasField("mac") else b"",
            ):
                # Poisoned server-side snapshot (MAC unverifiable by any
                # client): keep partial state instead of throwing, which would
                # loop refetch forever.
                self._logger.warn(
                    "snapshot LT-hash verification failed,"
                    " continuing with partial state",
                    {"collection": collection, "version": version},
                )
        self._set_collection_state(collection, version, lt_hash, index_value_map)
        return mutations

    async def _apply_patch(
        self, collection: str, patch: Any
    ) -> list[WaAppStateMutation]:
        patch_version = _normalize_proto_long(
            patch.version.version if patch.HasField("version") else None,
            f"patch.version.version ({collection})",
        )
        current = await self._get_collection_state(collection)
        if current.version != patch_version - 1:
            raise ValueError(
                f"patch version mismatch for {collection}:"
                f" local={current.version}, incoming={patch_version}"
            )

        patch_key_data: bytes | None = None
        if not self._crypto.is_mac_verification_skipped:
            patch_key_id = decode_proto_bytes(
                patch.keyId.id if patch.HasField("keyId") else None,
                f"patch.keyId.id ({collection})",
            )
            patch_key_data = await self._get_key_data(patch_key_id)
            if patch_key_data is None:
                raise WaAppStateMissingKeyError(
                    f"missing patch key {bytes_to_hex(patch_key_id)} for {collection}",
                    patch_key_id,
                    collection,
                )

        decrypted_mutations = await self._decrypt_patch_mutations(collection, patch)
        mac_mutations = [
            _MacMutation(
                operation=mutation.operation_code,
                index_mac=mutation.index_mac,
                value_mac=mutation.value_mac,
            )
            for mutation in decrypted_mutations
        ]
        value_macs = [mutation.value_mac for mutation in decrypted_mutations]
        next_state = await self._compute_next_collection_state(
            current.hash,
            current.index_value_map,
            mac_mutations,
            collection,
        )
        if patch_key_data is not None:
            await self._assert_patch_macs_match(
                patch,
                collection,
                patch_key_data,
                patch_version,
                next_state["hash"],
                value_macs,
            )
        self._set_collection_state(
            collection, patch_version, next_state["hash"], next_state["index_value_map"]
        )
        return [
            WaAppStateMutation(
                collection=mutation.collection,
                operation=mutation.operation,
                source=mutation.source,
                index=mutation.index,
                value=mutation.value,
                version=mutation.version,
                index_mac=mutation.index_mac,
                value_mac=mutation.value_mac,
                key_id=mutation.key_id,
                timestamp=mutation.timestamp,
            )
            for mutation in decrypted_mutations
        ]

    async def _decrypt_snapshot_records(
        self, collection: str, snapshot: Any
    ) -> list[tuple[WaAppStateDecryptedMutation, bytes]]:
        raw_records = list(snapshot.records or [])
        parsed: list[tuple[bytes, bytes, bytes]] = []
        for record in raw_records:
            record_key_id = decode_proto_bytes(
                record.keyId.id if record.HasField("keyId") else None,
                f"snapshot.record.keyId.id ({collection})",
            )
            parsed.append(
                (
                    decode_proto_bytes(
                        record.index.blob if record.HasField("index") else None,
                        f"snapshot.record.index.blob ({collection})",
                    ),
                    decode_proto_bytes(
                        record.value.blob if record.HasField("value") else None,
                        f"snapshot.record.value.blob ({collection})",
                    ),
                    record_key_id,
                )
            )
        await self._preload_key_data([record_key_id for _, _, record_key_id in parsed])

        async def _decrypt_one(
            index_mac: bytes, value_blob: bytes, record_key_id: bytes
        ) -> tuple[WaAppStateDecryptedMutation, bytes]:
            record_key_data = await self._get_key_data(record_key_id)
            if record_key_data is None:
                raise WaAppStateMissingKeyError(
                    f"missing snapshot mutation key {bytes_to_hex(record_key_id)}"
                    f" for {collection}",
                    record_key_id,
                    collection,
                )
            decrypted = self._crypto.decrypt_mutation(
                operation=WAProto_pb2.SyncdMutation.SET,
                key_id=record_key_id,
                key_data=record_key_data,
                index_mac=index_mac,
                value_blob=value_blob,
            )
            return decrypted, record_key_id

        return list(
            await asyncio.gather(
                *[
                    _decrypt_one(index_mac, value_blob, record_key_id)
                    for index_mac, value_blob, record_key_id in parsed
                ]
            )
        )

    async def _decrypt_patch_mutations(
        self, collection: str, patch: Any
    ) -> list[_DecryptedPatchMutation]:
        raw_mutations = list(patch.mutations or [])
        parsed: list[tuple[int, bytes, bytes, bytes]] = []
        for mutation in raw_mutations:
            has_operation = mutation.HasField("operation")
            operation_code = mutation.operation if has_operation else None
            if operation_code is None:
                raise ValueError(f"patch mutation is missing operation ({collection})")
            if not mutation.HasField("record"):
                raise ValueError(f"patch mutation is missing record ({collection})")
            record = mutation.record
            record_key_id = decode_proto_bytes(
                record.keyId.id if record.HasField("keyId") else None,
                f"patch.record.keyId.id ({collection})",
            )
            parsed.append(
                (
                    operation_code,
                    decode_proto_bytes(
                        record.index.blob if record.HasField("index") else None,
                        f"patch.record.index.blob ({collection})",
                    ),
                    decode_proto_bytes(
                        record.value.blob if record.HasField("value") else None,
                        f"patch.record.value.blob ({collection})",
                    ),
                    record_key_id,
                )
            )
        await self._preload_key_data(
            [record_key_id for _, _, _, record_key_id in parsed]
        )

        async def _decrypt_one(
            operation_code: int,
            index_mac: bytes,
            value_blob: bytes,
            record_key_id: bytes,
        ) -> _DecryptedPatchMutation:
            record_key_data = await self._get_key_data(record_key_id)
            if record_key_data is None:
                raise WaAppStateMissingKeyError(
                    f"missing mutation key {bytes_to_hex(record_key_id)}"
                    f" for {collection}",
                    record_key_id,
                    collection,
                )
            decrypted = self._crypto.decrypt_mutation(
                operation=operation_code,
                key_id=record_key_id,
                key_data=record_key_data,
                index_mac=index_mac,
                value_blob=value_blob,
            )
            timestamp_raw = (
                decrypted.value.timestamp
                if decrypted.value is not None and decrypted.value.HasField("timestamp")
                else None
            )
            return _DecryptedPatchMutation(
                collection=collection,
                operation=(
                    "remove"
                    if operation_code == WAProto_pb2.SyncdMutation.REMOVE
                    else "set"
                ),
                source="patch",
                operation_code=operation_code,
                index=decrypted.index,
                value=decrypted.value,
                version=decrypted.version,
                index_mac=decrypted.index_mac,
                value_mac=decrypted.value_mac,
                key_id=record_key_id,
                timestamp=_normalize_proto_long(
                    timestamp_raw, f"patch.record.value.timestamp ({collection})"
                ),
            )

        return list(
            await asyncio.gather(
                *[
                    _decrypt_one(operation_code, index_mac, value_blob, record_key_id)
                    for operation_code, index_mac, value_blob, record_key_id in parsed
                ]
            )
        )

    async def _assert_patch_macs_match(
        self,
        patch: Any,
        collection: str,
        patch_key_data: bytes,
        patch_version: int,
        next_hash: bytes,
        value_macs: Sequence[bytes],
    ) -> None:
        snapshot_mac = decode_proto_bytes(
            patch.snapshotMac if patch.HasField("snapshotMac") else None,
            f"patch.snapshotMac ({collection})",
        )
        expected_snapshot_mac = self._crypto.generate_snapshot_mac(
            patch_key_data, next_hash, patch_version, collection
        )
        # Non-fatal: wa-mob/wa-web tolerate this — patchMac below covers integrity.
        if not uint8_timing_safe_equal(expected_snapshot_mac, snapshot_mac):
            self._logger.debug(
                "patch snapshot MAC mismatch (tolerated)",
                {"collection": collection, "patchVersion": patch_version},
            )

        patch_mac = decode_proto_bytes(
            patch.patchMac if patch.HasField("patchMac") else None,
            f"patch.patchMac ({collection})",
        )
        expected_patch_mac = self._crypto.generate_patch_mac(
            patch_key_data, snapshot_mac, value_macs, patch_version, collection
        )
        if not uint8_timing_safe_equal(expected_patch_mac, patch_mac):
            raise ValueError(f"patch MAC mismatch for {collection}")

    async def _build_outgoing_patch(
        self,
        collection: str,
        snapshot: _SyncCollectionState,
        pending_mutations: Sequence[WaAppStateMutationInput],
        active_key: WaAppStateSyncKey | None,
    ) -> dict[str, Any]:
        if active_key is None:
            raise WaAppStateMissingKeyError(
                f"no sync key available to upload {collection}", None, collection
            )

        encrypted_mutations: list[Any] = []
        mac_mutations: list[_MacMutation] = []
        value_macs: list[bytes] = []
        for mutation in pending_mutations:
            value = mutation.value if mutation.operation == "set" else None
            operation_code = (
                WAProto_pb2.SyncdMutation.REMOVE
                if mutation.operation == "remove"
                else WAProto_pb2.SyncdMutation.SET
            )
            encrypted = self._crypto.encrypt_mutation(
                operation=operation_code,
                key_id=active_key.key_id,
                key_data=active_key.key_data,
                index=mutation.index,
                value=value,
                version=mutation.version,
            )
            record_message = WAProto_pb2.SyncdMutation()
            record_message.operation = operation_code
            record_message.record.keyId.id = bytes(active_key.key_id)
            record_message.record.index.blob = encrypted.index_mac
            record_message.record.value.blob = encrypted.value_blob
            encrypted_mutations.append(record_message)
            mac_mutations.append(
                _MacMutation(
                    operation=operation_code,
                    index_mac=encrypted.index_mac,
                    value_mac=encrypted.value_mac,
                )
            )
            value_macs.append(encrypted.value_mac)

        next_state = await self._compute_next_collection_state(
            snapshot.hash,
            snapshot.index_value_map,
            mac_mutations,
            collection,
        )
        patch_version = snapshot.version + 1
        snapshot_mac = self._crypto.generate_snapshot_mac(
            active_key.key_data, next_state["hash"], patch_version, collection
        )
        patch_mac = self._crypto.generate_patch_mac(
            active_key.key_data, snapshot_mac, value_macs, patch_version, collection
        )
        device_index = self._resolve_device_index()

        patch_message = WAProto_pb2.SyncdPatch()
        patch_message.mutations.extend(encrypted_mutations)
        patch_message.snapshotMac = snapshot_mac
        patch_message.patchMac = patch_mac
        patch_message.keyId.id = bytes(active_key.key_id)
        if device_index is not None:
            patch_message.deviceIndex = device_index
        return {
            "encoded_patch": patch_message.SerializeToString(),
            "context": _OutgoingPatchContext(
                collection=collection,
                patch_version=patch_version,
                next_hash=next_state["hash"],
                next_index_value_map=next_state["index_value_map"],
            ),
        }

    def _resolve_device_index(self) -> int | None:
        me_jid = self._get_current_me_jid() if self._get_current_me_jid else None
        if not me_jid:
            return None
        try:
            _user, _server, device = parse_signal_address_from_jid(me_jid)
            return device
        except Exception as error:
            self._logger.debug(
                "app-state could not parse device index from me jid",
                {"meJid": me_jid, "message": str(to_error(error))},
            )
            return None

    async def _compute_next_collection_state(
        self,
        base_hash: bytes,
        base_map: Mapping[str, bytes],
        mutations: Sequence[_MacMutation],
        collection: str,
    ) -> dict[str, Any]:
        index_value_map = dict(base_map)
        add_values: list[bytes] = []
        remove_values: list[bytes] = []
        missing_remove_count = 0
        for mutation in mutations:
            index_mac_hex = bytes_to_hex(mutation.index_mac)
            existing = index_value_map.get(index_mac_hex)
            if mutation.operation == WAProto_pb2.SyncdMutation.REMOVE:
                if existing is None:
                    missing_remove_count += 1
                    continue
                del index_value_map[index_mac_hex]
                remove_values.append(existing)
                continue
            if existing is not None:
                remove_values.append(existing)
            index_value_map[index_mac_hex] = mutation.value_mac
            add_values.append(mutation.value_mac)
        if missing_remove_count > 0:
            self._logger.warn(
                "app-state mutation remove index mac not found",
                {"collection": collection, "missingRemoveCount": missing_remove_count},
            )

        next_hash = self._crypto.lt_hash_subtract_then_add(
            base_hash, add_values, remove_values
        )
        return {"hash": next_hash.hash, "index_value_map": index_value_map}

    def _group_pending_mutations(
        self, pending_mutations: Sequence[WaAppStateMutationInput]
    ) -> dict[str, list[WaAppStateMutationInput]]:
        grouped: dict[str, list[WaAppStateMutationInput]] = {}
        for mutation in pending_mutations:
            items = grouped.get(mutation.collection)
            if items is not None:
                items.append(mutation)
            else:
                grouped[mutation.collection] = [mutation]

        compacted: dict[str, list[WaAppStateMutationInput]] = {}
        for collection, items in grouped.items():
            seen_indexes: set[str] = set()
            reversed_items: list[WaAppStateMutationInput] = []
            for index in range(len(items) - 1, -1, -1):
                mutation = items[index]
                if mutation.index in seen_indexes:
                    continue
                seen_indexes.add(mutation.index)
                reversed_items.append(mutation)
            compacted[collection] = list(reversed(reversed_items))
        return compacted

    async def _preload_key_data(self, key_ids: Sequence[bytes]) -> None:
        if not key_ids:
            return
        context = self._require_sync_context()
        missing_key_ids: list[bytes] = []
        missing_key_hexes: set[str] = set()
        for key_id in key_ids:
            key_hex = bytes_to_hex(key_id)
            if key_hex in context.keys or key_hex in missing_key_hexes:
                continue
            missing_key_hexes.add(key_hex)
            missing_key_ids.append(key_id)
        if not missing_key_ids:
            return
        loaded = await self._store.get_sync_key_data_batch(missing_key_ids)
        for index, key_id in enumerate(missing_key_ids):
            value = loaded[index]
            context.keys[bytes_to_hex(key_id)] = (
                bytes(value) if value is not None else None
            )

    async def _get_key_data(self, key_id: bytes) -> bytes | None:
        context = self._require_sync_context()
        key_hex = bytes_to_hex(key_id)
        if key_hex in context.keys:
            return context.keys[key_hex]
        value = await self._store.get_sync_key_data(key_id)
        context.keys[key_hex] = bytes(value) if value is not None else None
        return context.keys[key_hex]

    async def _get_collection_state(self, collection: str) -> _SyncCollectionState:
        context = self._require_sync_context()
        cached = context.collections.get(collection)
        if cached is not None:
            return cached
        state = await self._store.get_collection_state(collection)
        fresh = _SyncCollectionState(
            initialized=state.initialized,
            version=state.version,
            hash=bytes(state.hash),
            index_value_map=dict(state.index_value_map),
        )
        context.collections[collection] = fresh
        return fresh

    def _set_collection_state(
        self,
        collection: str,
        version: int,
        collection_hash: bytes,
        index_value_map: Mapping[str, bytes],
    ) -> None:
        context = self._require_sync_context()
        context.collections[collection] = _SyncCollectionState(
            initialized=True,
            version=version,
            hash=bytes(collection_hash),
            index_value_map=dict(index_value_map),
        )
        context.dirty_collections.add(collection)

    async def _persist_collection_updates(self) -> None:
        context = self._require_sync_context()
        updates: list[WaAppStateCollectionStateUpdate] = []
        for collection in context.dirty_collections:
            state = context.collections.get(collection)
            if state is None:
                continue
            updates.append(
                WaAppStateCollectionStateUpdate(
                    collection=collection,
                    version=state.version,
                    hash=state.hash,
                    index_value_map=dict(state.index_value_map),
                )
            )
        if not updates:
            return
        await self._store.set_collection_states(updates)

    def _require_sync_context(self) -> _SyncContext:
        if self._sync_context is None:
            raise ValueError("app-state sync context is not initialized")
        return self._sync_context
