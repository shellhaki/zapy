"""Port of the retry-builder case in ``builders.test.ts``."""

from __future__ import annotations

from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._transport.node.builders.retry import (
    RetryKey,
    RetryKeyBundle,
    RetryReceiptNodeInput,
    build_retry_receipt_node,
)
from zapy._transport.types import BinaryNode


def _children(node: BinaryNode) -> list[BinaryNode]:
    assert isinstance(node.content, list)
    return node.content


def test_retry_builder_emits_registration_and_key_bundle_payload() -> None:
    node = build_retry_receipt_node(
        RetryReceiptNodeInput(
            stanza_id="stanza-1",
            to="5511@s.whatsapp.net",
            original_msg_id="msg-1",
            retry_count=1,
            t="100",
            registration_id=321,
            keys=RetryKeyBundle(
                identity=bytes(32),
                key=RetryKey(id=7, public_key=bytes([1]) * 32),
                skey=RetryKey(
                    id=8,
                    public_key=bytes([2]) * 32,
                    signature=bytes([3]) * 64,
                ),
                device_identity=bytes([1, 2, 3]),
            ),
        )
    )
    assert node.tag == "receipt"
    assert node.attrs["type"] == "retry"
    children = _children(node)
    assert any(child.tag == WA_NODE_TAGS["REGISTRATION"] for child in children)
    assert any(child.tag == "keys" for child in children)
    assert children[0].attrs["error"] == "0"

    keys_node = next(child for child in children if child.tag == "keys")
    key_children = _children(keys_node)
    assert [child.tag for child in key_children] == [
        WA_NODE_TAGS["TYPE"],
        WA_NODE_TAGS["IDENTITY"],
        WA_NODE_TAGS["SKEY"],
        WA_NODE_TAGS["KEY"],
        WA_NODE_TAGS["DEVICE_IDENTITY"],
    ]
    skey_node = next(
        child for child in key_children if child.tag == WA_NODE_TAGS["SKEY"]
    )
    skey_parts = _children(skey_node)
    assert [part.tag for part in skey_parts] == [
        WA_NODE_TAGS["ID"],
        WA_NODE_TAGS["VALUE"],
        WA_NODE_TAGS["SIGNATURE"],
    ]
    assert skey_parts[1].content == bytes([2]) * 32

    node_without_keys = build_retry_receipt_node(
        RetryReceiptNodeInput(
            stanza_id="stanza-2",
            to="5511@s.whatsapp.net",
            original_msg_id="msg-2",
            retry_count=2,
            t="200",
            registration_id=777,
            participant="5511:2@s.whatsapp.net",
            recipient="5511:3@s.whatsapp.net",
            error=409,
            category_peer=True,
        )
    )
    assert node_without_keys.attrs["participant"] == "5511:2@s.whatsapp.net"
    assert node_without_keys.attrs["recipient"] == "5511:3@s.whatsapp.net"
    assert node_without_keys.attrs["category"] == "peer"
    without_keys_children = _children(node_without_keys)
    assert not any(child.tag == "keys" for child in without_keys_children)
    assert without_keys_children[0].attrs["error"] == "409"
