"""App-state sync IQ response parser (mirrors ``parsers/response-parser.ts``)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from zapy._appstate.constants import (
    WA_APP_STATE_COLLECTION_STATES,
    WA_APP_STATE_ERROR_CODES,
)
from zapy._appstate.types import AppStateCollectionName, AppStateCollectionState
from zapy._appstate.utils import parse_collection_name
from zapy._proto import WAProto_pb2
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS
from zapy._transport.node.helpers import (
    decode_node_content_base64_or_bytes,
    find_node_child,
    find_node_children_by_tags,
    get_node_children_by_tag,
)
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int


@dataclass(frozen=True, slots=True)
class CollectionResponsePayload:
    """One parsed `<collection>` sync payload with patches/snapshot."""

    collection: AppStateCollectionName
    state: AppStateCollectionState
    version: int | None = None
    patches: list[Any] = field(default_factory=list)
    snapshot_reference: Any | None = None


def parse_sync_response(iq_node: BinaryNode) -> list[CollectionResponsePayload]:
    """Parse an app-state ``sync`` IQ response into one payload per collection,
    decoding embedded patches and snapshot references."""
    if iq_node.tag != WA_NODE_TAGS["IQ"]:
        raise ValueError(f"invalid sync response tag {iq_node.tag}")
    sync_node = find_node_child(iq_node, WA_NODE_TAGS["SYNC"])
    if sync_node is None:
        if iq_node.attrs.get("type") == WA_IQ_TYPES["ERROR"]:
            error_node = find_node_child(iq_node, WA_NODE_TAGS["ERROR"])
            code = error_node.attrs.get("code", "unknown") if error_node else "unknown"
            text = error_node.attrs.get("text", "unknown") if error_node else "unknown"
            raise ValueError(f"sync iq failed ({code}: {text})")
        raise ValueError("sync response is missing <sync> node")

    payloads: list[CollectionResponsePayload] = []
    collection_nodes = get_node_children_by_tag(sync_node, WA_NODE_TAGS["COLLECTION"])
    for collection_node in collection_nodes:
        name = collection_node.attrs.get("name")
        collection = parse_collection_name(name)
        if collection is None:
            raise ValueError(
                f"invalid app-state collection name: {name or 'undefined'}"
            )
        state = parse_collection_state(collection_node)
        version_attr = collection_node.attrs.get("version")
        version: int | None = None
        if version_attr:
            version = parse_optional_int(version_attr)
            if version is None:
                raise ValueError(
                    f'invalid app-state collection version "{version_attr}"'
                )

        patches_node, snapshot_node = find_node_children_by_tags(
            collection_node, [WA_NODE_TAGS["PATCHES"], WA_NODE_TAGS["SNAPSHOT"]]
        )

        patches: list[Any] = []
        if patches_node is not None:
            for patch_node in get_node_children_by_tag(
                patches_node, WA_NODE_TAGS["PATCH"]
            ):
                patches.append(
                    WAProto_pb2.SyncdPatch.FromString(
                        decode_node_content_base64_or_bytes(
                            patch_node.content, "collection.patches.patch"
                        )
                    )
                )
        snapshot_reference = (
            WAProto_pb2.ExternalBlobReference.FromString(
                decode_node_content_base64_or_bytes(
                    snapshot_node.content, "collection.snapshot"
                )
            )
            if snapshot_node is not None
            else None
        )

        payloads.append(
            CollectionResponsePayload(
                collection=collection,
                state=state,
                version=version,
                patches=patches,
                snapshot_reference=snapshot_reference,
            )
        )
    return payloads


def parse_collection_state(node: BinaryNode) -> AppStateCollectionState:
    """Read a ``<collection>`` node into its collection state (success /
    has-more / conflict / fatal / retryable) from ``type`` and error code."""
    node_type = node.attrs.get("type")
    has_more_patches = node.attrs.get("has_more_patches") == "true"
    if node_type != WA_IQ_TYPES["ERROR"]:
        return (
            WA_APP_STATE_COLLECTION_STATES["SUCCESS_HAS_MORE"]
            if has_more_patches
            else WA_APP_STATE_COLLECTION_STATES["SUCCESS"]
        )

    error_node = find_node_child(node, WA_NODE_TAGS["ERROR"])
    code = error_node.attrs.get("code") if error_node is not None else None
    if code == WA_APP_STATE_ERROR_CODES["CONFLICT"]:
        return (
            WA_APP_STATE_COLLECTION_STATES["CONFLICT_HAS_MORE"]
            if has_more_patches
            else WA_APP_STATE_COLLECTION_STATES["CONFLICT"]
        )
    if code in (
        WA_APP_STATE_ERROR_CODES["BAD_REQUEST"],
        WA_APP_STATE_ERROR_CODES["NOT_FOUND"],
        WA_APP_STATE_ERROR_CODES["NOT_ALLOWED"],
        WA_APP_STATE_ERROR_CODES["NOT_ACCEPTABLE"],
    ):
        return WA_APP_STATE_COLLECTION_STATES["ERROR_FATAL"]
    return WA_APP_STATE_COLLECTION_STATES["ERROR_RETRY"]
