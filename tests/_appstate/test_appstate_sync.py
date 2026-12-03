"""Port of ``src/appstate/sync/__tests__/appstate-sync.test.ts``."""

from __future__ import annotations

import json
from typing import Any

from zapy._appstate.constants import (
    APP_STATE_EMPTY_LT_HASH,
    WA_APP_STATE_COLLECTION_STATES,
    WA_APP_STATE_COLLECTIONS,
)
from zapy._appstate.crypto import WaAppStateCrypto
from zapy._appstate.sync import WaAppStateSyncClient
from zapy._appstate.types import WaAppStateMutationInput, WaAppStateSyncOptions
from zapy._appstate.utils import key_epoch
from zapy._infra.log import Logger, create_noop_logger
from zapy._proto import WAProto_pb2
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS
from zapy._store.contracts.appstate import (
    WaAppStateCollectionStateUpdate,
    WaAppStateSyncKey as StoreSyncKey,
)
from zapy._store.memory.appstate import WaAppStateMemoryStore
from zapy._transport.types import BinaryNode
from zapy._util.bytes import bytes_to_hex


class _FixedClock:
    """Deterministic clock stub implementing the ``ServerClock`` protocol."""

    def now_ms(self) -> int:
        return 1_700_000_000_000

    def now_seconds(self) -> int:
        return 1_700_000_000


def _children(node: BinaryNode) -> list[BinaryNode]:
    assert isinstance(node.content, list)
    return node.content


def _collection_node(node: BinaryNode) -> BinaryNode:
    sync_node = _children(node)[0]
    return _children(sync_node)[0]


def _result_collection(version: str) -> BinaryNode:
    return BinaryNode(
        tag=WA_NODE_TAGS["IQ"],
        attrs={"type": WA_IQ_TYPES["RESULT"]},
        content=[
            BinaryNode(
                tag=WA_NODE_TAGS["SYNC"],
                attrs={},
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["COLLECTION"],
                        attrs={
                            "name": WA_APP_STATE_COLLECTIONS["REGULAR_LOW"],
                            "version": version,
                        },
                    )
                ],
            )
        ],
    )


def _pin_mutation(
    collection: str, timestamp: int, pinned: bool
) -> WaAppStateMutationInput:
    return WaAppStateMutationInput(
        collection=collection,
        operation="set",
        index=json.dumps(["pin_v1", "120363078720039631@g.us"]),
        value={"timestamp": timestamp, "pinAction": {"pinned": pinned}},
        version=5,
        timestamp=timestamp,
    )


async def test_appstate_sync_builds_outgoing_patch_without_inline_version() -> None:
    store = WaAppStateMemoryStore()
    key = StoreSyncKey(
        key_id=bytes([0, 1, 0, 0, 0, 2]), key_data=bytes([9] * 32), timestamp=2
    )
    await store.upsert_sync_keys([key])
    await store.set_collection_states(
        [
            WaAppStateCollectionStateUpdate(
                collection=WA_APP_STATE_COLLECTIONS["REGULAR_LOW"],
                version=10,
                hash=APP_STATE_EMPTY_LT_HASH,
                index_value_map={},
            )
        ]
    )

    captured: dict[str, Any] = {}

    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        patch_node = _children(_collection_node(node))[0]
        assert isinstance(patch_node.content, bytes)
        captured["patch"] = WAProto_pb2.SyncdPatch.FromString(patch_node.content)
        return _result_collection("11")

    client = WaAppStateSyncClient(
        logger=create_noop_logger(),
        query=query,
        store=store,
        server_clock=_FixedClock(),
        get_current_me_jid=lambda: "5511999999999:3@s.whatsapp.net",
    )

    await client.sync(
        WaAppStateSyncOptions(
            collections=[WA_APP_STATE_COLLECTIONS["REGULAR_LOW"]],
            pending_mutations=[
                _pin_mutation(WA_APP_STATE_COLLECTIONS["REGULAR_LOW"], 3_000, True)
            ],
        )
    )

    assert "patch" in captured
    patch = captured["patch"]
    assert not patch.HasField("version")
    assert len(patch.mutations) == 1
    assert bytes_to_hex(bytes(patch.keyId.id)) == bytes_to_hex(key.key_id)
    assert patch.deviceIndex == 3
    assert not patch.HasField("clientDebugData")


async def test_appstate_sync_uploads_mutation_for_persisted_empty_v0() -> None:
    store = WaAppStateMemoryStore()
    key = StoreSyncKey(
        key_id=bytes([0, 1, 0, 0, 0, 3]), key_data=bytes([9] * 32), timestamp=3
    )
    await store.upsert_sync_keys([key])
    await store.set_collection_states(
        [
            WaAppStateCollectionStateUpdate(
                collection=WA_APP_STATE_COLLECTIONS["REGULAR_LOW"],
                version=0,
                hash=APP_STATE_EMPTY_LT_HASH,
                index_value_map={},
            )
        ]
    )

    calls = {"count": 0, "saw_patch": False}

    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        calls["count"] += 1
        content = _collection_node(node).content
        children = content if isinstance(content, list) else []
        calls["saw_patch"] = any(
            child.tag == WA_NODE_TAGS["PATCH"] for child in children
        )
        return _result_collection("1")

    client = WaAppStateSyncClient(
        logger=create_noop_logger(),
        query=query,
        store=store,
        server_clock=_FixedClock(),
        get_current_me_jid=lambda: "5511999999999:3@s.whatsapp.net",
    )

    await client.sync(
        WaAppStateSyncOptions(
            collections=[WA_APP_STATE_COLLECTIONS["REGULAR_LOW"]],
            pending_mutations=[
                _pin_mutation(WA_APP_STATE_COLLECTIONS["REGULAR_LOW"], 3_000, True)
            ],
        )
    )

    assert calls["count"] == 1
    assert calls["saw_patch"] is True


async def test_appstate_sync_marks_empty_bootstrap_initialized_for_next_round() -> None:
    store = WaAppStateMemoryStore()
    key = StoreSyncKey(
        key_id=bytes([0, 1, 0, 0, 0, 4]), key_data=bytes([9] * 32), timestamp=4
    )
    await store.upsert_sync_keys([key])

    calls = {"count": 0}
    patch_by_call: list[bool] = []
    snapshot_by_call: list[str | None] = []
    version_by_call: list[str | None] = []

    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        calls["count"] += 1
        collection = _collection_node(node)
        content = collection.content
        children = content if isinstance(content, list) else []
        patch_by_call.append(
            any(child.tag == WA_NODE_TAGS["PATCH"] for child in children)
        )
        snapshot_by_call.append(collection.attrs.get("return_snapshot"))
        version_by_call.append(collection.attrs.get("version"))
        return _result_collection("0" if calls["count"] == 1 else "1")

    client = WaAppStateSyncClient(
        logger=create_noop_logger(),
        query=query,
        store=store,
        server_clock=_FixedClock(),
        get_current_me_jid=lambda: "5511999999999:3@s.whatsapp.net",
    )

    await client.sync(
        WaAppStateSyncOptions(
            collections=[WA_APP_STATE_COLLECTIONS["REGULAR_LOW"]],
            pending_mutations=[
                _pin_mutation(WA_APP_STATE_COLLECTIONS["REGULAR_LOW"], 4_000, False)
            ],
        )
    )

    assert calls["count"] == 2
    assert patch_by_call == [False, True]
    assert snapshot_by_call == ["true", "false"]
    assert version_by_call == ["0", "0"]


async def test_appstate_sync_inlines_external_mutations_for_validate() -> None:
    store = WaAppStateMemoryStore()
    key = StoreSyncKey(
        key_id=bytes([0, 1, 0, 0, 0, 5]), key_data=bytes([7] * 32), timestamp=5
    )
    await store.upsert_sync_keys([key])

    external_mutations = WAProto_pb2.SyncdMutations(mutations=[]).SerializeToString()
    patch_bytes = WAProto_pb2.SyncdPatch(
        version={"version": 1},
        externalMutations={
            "directPath": "/external/patch/blob",
            "mediaKey": bytes([1] * 32),
            "fileSha256": bytes([2] * 32),
            "fileEncSha256": bytes([3] * 32),
        },
        keyId={"id": key.key_id},
    ).SerializeToString()

    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        return BinaryNode(
            tag=WA_NODE_TAGS["IQ"],
            attrs={"type": WA_IQ_TYPES["RESULT"]},
            content=[
                BinaryNode(
                    tag=WA_NODE_TAGS["SYNC"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["COLLECTION"],
                            attrs={
                                "name": WA_APP_STATE_COLLECTIONS["REGULAR_LOW"],
                                "version": "1",
                            },
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["PATCHES"],
                                    attrs={},
                                    content=[
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["PATCH"],
                                            attrs={},
                                            content=patch_bytes,
                                        )
                                    ],
                                )
                            ],
                        )
                    ],
                )
            ],
        )

    client = WaAppStateSyncClient(
        logger=create_noop_logger(),
        query=query,
        store=store,
        server_clock=_FixedClock(),
        skip_mac_verification=True,
    )

    observed: dict[str, Any] = {"calls": 0}

    async def download(collection: str, kind: str, ref: Any) -> bytes:
        observed["calls"] += 1
        observed["kind"] = kind
        observed["ref"] = ref
        return bytes(external_mutations)

    result = await client.sync(
        WaAppStateSyncOptions(
            collections=[WA_APP_STATE_COLLECTIONS["REGULAR_LOW"]],
            download_external_blob=download,
        )
    )

    assert observed["calls"] == 1
    assert observed["kind"] == "patch"
    assert bytes_to_hex(bytes(observed["ref"].mediaKey)) == bytes_to_hex(
        bytes([1] * 32)
    )
    assert len(result.collections) == 1
    assert result.collections[0].collection == WA_APP_STATE_COLLECTIONS["REGULAR_LOW"]
    assert result.collections[0].state == WA_APP_STATE_COLLECTION_STATES["SUCCESS"]
    persisted = await store.get_collection_state(
        WA_APP_STATE_COLLECTIONS["REGULAR_LOW"]
    )
    assert persisted.version == 1


async def test_appstate_ensure_initial_sync_key_mints_key_with_fingerprint() -> None:
    store = WaAppStateMemoryStore()

    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        raise AssertionError("query must not be called")

    client = WaAppStateSyncClient(
        logger=create_noop_logger(),
        query=query,
        store=store,
        server_clock=_FixedClock(),
    )

    assert await store.get_active_sync_key() is None
    first = await client.ensure_initial_sync_key()
    assert len(first.key_id) == 6
    assert first.key_id[0] == 0
    assert first.key_id[1] == 0
    assert key_epoch(first.key_id) >= 1
    assert len(first.key_data) == 32
    assert first.fingerprint is not None
    assert first.fingerprint.currentIndex == 0
    assert list(first.fingerprint.deviceIndexes) == [0]
    assert isinstance(first.fingerprint.rawId, int)

    second = await client.ensure_initial_sync_key()
    assert second.key_id == first.key_id
    assert second.key_data == first.key_data


async def test_appstate_sync_applies_catchup_on_conflict_and_reuploads() -> None:
    store = WaAppStateMemoryStore()
    key = StoreSyncKey(
        key_id=bytes([0, 0, 0, 0, 0, 8]), key_data=bytes([9] * 32), timestamp=4
    )
    await store.upsert_sync_keys([key])

    conflict_patches = [
        BinaryNode(
            tag=WA_NODE_TAGS["PATCH"],
            attrs={},
            content=WAProto_pb2.SyncdPatch(version={"version": v}).SerializeToString(),
        )
        for v in (1, 2)
    ]

    calls = {"count": 0}
    patch_by_call: list[bool] = []

    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        calls["count"] += 1
        content = _collection_node(node).content
        children = content if isinstance(content, list) else []
        patch_by_call.append(
            any(child.tag == WA_NODE_TAGS["PATCH"] for child in children)
        )
        if calls["count"] == 1:
            collection = BinaryNode(
                tag=WA_NODE_TAGS["COLLECTION"],
                attrs={
                    "type": "error",
                    "name": WA_APP_STATE_COLLECTIONS["CRITICAL_BLOCK"],
                },
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["ERROR"],
                        attrs={"code": "409", "text": "conflict"},
                    ),
                    BinaryNode(
                        tag=WA_NODE_TAGS["PATCHES"], attrs={}, content=conflict_patches
                    ),
                ],
            )
        else:
            collection = BinaryNode(
                tag=WA_NODE_TAGS["COLLECTION"],
                attrs={
                    "name": WA_APP_STATE_COLLECTIONS["CRITICAL_BLOCK"],
                    "version": "3",
                },
            )
        return BinaryNode(
            tag=WA_NODE_TAGS["IQ"],
            attrs={"type": WA_IQ_TYPES["RESULT"]},
            content=[
                BinaryNode(tag=WA_NODE_TAGS["SYNC"], attrs={}, content=[collection])
            ],
        )

    client = WaAppStateSyncClient(
        logger=create_noop_logger(),
        query=query,
        store=store,
        server_clock=_FixedClock(),
        mobile_primary=lambda: True,
        skip_mac_verification=True,
    )

    result = await client.sync(
        WaAppStateSyncOptions(
            collections=[WA_APP_STATE_COLLECTIONS["CRITICAL_BLOCK"]],
            pending_mutations=[
                WaAppStateMutationInput(
                    collection=WA_APP_STATE_COLLECTIONS["CRITICAL_BLOCK"],
                    operation="set",
                    index=json.dumps(["setting_pushName"]),
                    value={"timestamp": 4_000, "pushNameSetting": {"name": "Maria"}},
                    version=1,
                    timestamp=4_000,
                )
            ],
        )
    )

    assert calls["count"] == 2
    assert patch_by_call == [True, True]
    assert result.collections[0].state == WA_APP_STATE_COLLECTION_STATES["SUCCESS"]
    persisted = await store.get_collection_state(
        WA_APP_STATE_COLLECTIONS["CRITICAL_BLOCK"]
    )
    assert persisted.version == 3


async def test_appstate_mobile_primary_uploads_patch_without_snapshot() -> None:
    store = WaAppStateMemoryStore()
    key = StoreSyncKey(
        key_id=bytes([0, 0, 0, 0, 0, 7]), key_data=bytes([9] * 32), timestamp=4
    )
    await store.upsert_sync_keys([key])

    snapshot_by_call: list[str | None] = []
    patch_by_call: list[bool] = []

    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        collection = _collection_node(node)
        content = collection.content
        children = content if isinstance(content, list) else []
        snapshot_by_call.append(collection.attrs.get("return_snapshot"))
        patch_by_call.append(
            any(child.tag == WA_NODE_TAGS["PATCH"] for child in children)
        )
        return BinaryNode(
            tag=WA_NODE_TAGS["IQ"],
            attrs={"type": WA_IQ_TYPES["RESULT"]},
            content=[
                BinaryNode(
                    tag=WA_NODE_TAGS["SYNC"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["COLLECTION"],
                            attrs={
                                "name": WA_APP_STATE_COLLECTIONS["CRITICAL_BLOCK"],
                                "version": "1",
                            },
                        )
                    ],
                )
            ],
        )

    client = WaAppStateSyncClient(
        logger=create_noop_logger(),
        query=query,
        store=store,
        server_clock=_FixedClock(),
        mobile_primary=lambda: True,
        skip_mac_verification=True,
    )

    result = await client.sync(
        WaAppStateSyncOptions(
            collections=[WA_APP_STATE_COLLECTIONS["CRITICAL_BLOCK"]],
            pending_mutations=[
                WaAppStateMutationInput(
                    collection=WA_APP_STATE_COLLECTIONS["CRITICAL_BLOCK"],
                    operation="set",
                    index=json.dumps(["setting_pushName"]),
                    value={"timestamp": 4_000, "pushNameSetting": {"name": "Maria"}},
                    version=1,
                    timestamp=4_000,
                )
            ],
        )
    )

    assert snapshot_by_call == ["false"]
    assert patch_by_call == [True]
    assert result.collections[0].state == WA_APP_STATE_COLLECTION_STATES["SUCCESS"]


class _CountingLogger:
    """Logger stub counting ``warn`` calls for the poisoned-snapshot test."""

    def __init__(self) -> None:
        self.warn_count = 0

    @property
    def level(self) -> str:
        return "trace"

    def trace(self, message: str, context: dict[str, Any] | None = None) -> None:
        return None

    def debug(self, message: str, context: dict[str, Any] | None = None) -> None:
        return None

    def info(self, message: str, context: dict[str, Any] | None = None) -> None:
        return None

    def warn(self, message: str, context: dict[str, Any] | None = None) -> None:
        self.warn_count += 1

    def error(self, message: str, context: dict[str, Any] | None = None) -> None:
        return None

    def child(self, bindings: dict[str, Any], level: str | None = None) -> Logger:
        return self


async def test_appstate_sync_tolerates_poisoned_snapshot_mac() -> None:
    store = WaAppStateMemoryStore()
    key = StoreSyncKey(
        key_id=bytes([0, 0, 0, 0, 0, 9]), key_data=bytes([11] * 32), timestamp=9
    )
    await store.upsert_sync_keys([key])

    # Build a real, fully decryptable snapshot, then corrupt only its aggregate
    # MAC — exactly the server-side LT-hash inconsistency seen in production.
    snapshot_crypto = WaAppStateCrypto()
    record = snapshot_crypto.encrypt_mutation(
        operation=WAProto_pb2.SyncdMutation.SET,
        key_id=key.key_id,
        key_data=key.key_data,
        index=json.dumps(["mute", "120363078720039631@g.us"]),
        value={"timestamp": 1_000, "muteAction": {"muted": True}},
        version=1,
    )
    version = 7
    lt_hash = snapshot_crypto.lt_hash_add(APP_STATE_EMPTY_LT_HASH, [record.value_mac])
    valid_mac = snapshot_crypto.generate_snapshot_mac(
        key.key_data, lt_hash, version, WA_APP_STATE_COLLECTIONS["REGULAR_HIGH"]
    )
    poisoned_mac = bytearray(valid_mac)
    poisoned_mac[0] ^= 0xFF

    snapshot_bytes = WAProto_pb2.SyncdSnapshot(
        version={"version": version},
        records=[
            {
                "index": {"blob": record.index_mac},
                "value": {"blob": record.value_blob},
                "keyId": {"id": key.key_id},
            }
        ],
        keyId={"id": key.key_id},
        mac=bytes(poisoned_mac),
    ).SerializeToString()

    snapshot_ref = WAProto_pb2.ExternalBlobReference(
        directPath="/snapshot/blob",
        mediaKey=bytes([1] * 32),
        fileSha256=bytes([2] * 32),
        fileEncSha256=bytes([3] * 32),
    ).SerializeToString()

    async def query(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        return BinaryNode(
            tag=WA_NODE_TAGS["IQ"],
            attrs={"type": WA_IQ_TYPES["RESULT"]},
            content=[
                BinaryNode(
                    tag=WA_NODE_TAGS["SYNC"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["COLLECTION"],
                            attrs={
                                "name": WA_APP_STATE_COLLECTIONS["REGULAR_HIGH"],
                                "version": str(version),
                            },
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["SNAPSHOT"],
                                    attrs={},
                                    content=snapshot_ref,
                                )
                            ],
                        )
                    ],
                )
            ],
        )

    logger = _CountingLogger()
    client = WaAppStateSyncClient(
        logger=logger,
        query=query,
        store=store,
        server_clock=_FixedClock(),
    )

    observed = {"calls": 0}

    async def download(collection: str, kind: str, ref: Any) -> bytes:
        observed["calls"] += 1
        assert kind == "snapshot"
        return bytes(snapshot_bytes)

    result = await client.sync(
        WaAppStateSyncOptions(
            collections=[WA_APP_STATE_COLLECTIONS["REGULAR_HIGH"]],
            download_external_blob=download,
        )
    )

    # Does not throw, does not loop into ERROR_RETRY: one download, success.
    assert observed["calls"] == 1
    assert len(result.collections) == 1
    assert result.collections[0].state == WA_APP_STATE_COLLECTION_STATES["SUCCESS"]
    assert logger.warn_count >= 1

    # Partial state persists so the collection leaves version 0 and later
    # patches apply incrementally instead of re-requesting the snapshot.
    persisted = await store.get_collection_state(
        WA_APP_STATE_COLLECTIONS["REGULAR_HIGH"]
    )
    assert persisted.version == version
    assert persisted.initialized is True
    assert len(persisted.index_value_map) == 1
