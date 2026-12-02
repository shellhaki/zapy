"""Port of the TS node tests (helpers, iq, orchestrator, xml, transport)."""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Callable
from typing import Any

import pytest

from zapy._infra.log import create_noop_logger
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._transport.node import helpers as node_helpers
from zapy._transport.node.orchestrator import WaNodeOrchestrator
from zapy._transport.node.query import (
    assert_iq_result,
    build_iq_node,
    parse_iq_error,
    query_with_context,
)
from zapy._transport.node.xml import format_binary_node_as_xml
from zapy._transport.types import BinaryNode
from zapy._util.bytes import bytes_to_base64


async def _wait_for(
    predicate: Callable[[], bool], message: str, timeout_ms: float = 2000
) -> None:
    deadline = time.monotonic() + timeout_ms / 1000
    while not predicate():
        if time.monotonic() > deadline:
            raise TimeoutError(message)
        await asyncio.sleep(0)


def test_node_helpers_parse_children_and_binary_payloads() -> None:
    node = BinaryNode(
        tag="root",
        attrs={},
        content=[
            BinaryNode(tag="a", attrs={}, content="hello"),
            BinaryNode(tag="b", attrs={}, content=bytes([1, 2])),
            BinaryNode(
                tag="parent",
                attrs={},
                content=[
                    BinaryNode(
                        tag="b", attrs={"name": "child-value"}, content="child"
                    )
                ],
            ),
        ],
    )

    assert len(node_helpers.get_node_children(node)) == 3
    found_a = node_helpers.find_node_child(node, "a")
    assert found_a is not None and found_a.tag == "a"
    assert len(node_helpers.get_node_children_by_tag(node, "b")) == 1
    assert node_helpers.has_node_child(node, "x") is False
    assert node_helpers.find_node_children_by_tags(node, ["a", "b", "x"]) == [
        node_helpers.get_node_children(node)[0],
        node_helpers.get_node_children(node)[1],
        None,
    ]
    second_child = node_helpers.get_node_children(node)[1]
    assert second_child in node_helpers.get_node_children_by_tag(node, "b")
    assert node_helpers.get_node_children_tags(node) == ["a", "b", "parent"]
    utf8_by_tag = node_helpers.get_node_children_non_empty_utf8_by_tag
    assert utf8_by_tag(node, "a", "root.a") == ["hello"]
    assert utf8_by_tag(node, "missing", "root.missing") == []
    attr_values = node_helpers.get_node_children_non_empty_attr_values_by_tag
    assert attr_values(node, "b", "name") == []
    assert len(node_helpers.get_node_children_by_tag_from_children(node, "b")) == 1
    assert (
        node_helpers.get_node_children_by_tag_from_children(node, "b")[0].attrs["name"]
        == "child-value"
    )

    child_a = node_helpers.find_node_child(node, "a")
    assert child_a is not None
    decoded = node_helpers.decode_node_content_utf8_or_bytes(
        child_a.content, "a.content"
    )
    assert decoded == b"hello"

    assert node_helpers.decode_node_content_base64_or_bytes(
        bytes_to_base64(bytes([7, 8])), "field"
    ) == bytes([7, 8])
    with pytest.raises(ValueError, match="missing binary node content"):
        node_helpers.decode_node_content_base64_or_bytes(None, "missing")


async def test_iq_helpers_build_parse_and_assert_results() -> None:
    iq = build_iq_node(
        WA_IQ_TYPES["GET"],
        "server",
        "w:test",
        [BinaryNode(tag="x", attrs={})],
        {"id": "1"},
    )
    assert iq.tag == WA_NODE_TAGS["IQ"]
    assert iq.attrs["type"] == WA_IQ_TYPES["GET"]
    assert iq.attrs["id"] == "1"

    ok = BinaryNode(tag="iq", attrs={"type": "result"})
    assert_iq_result(ok, "ctx")

    err_node = BinaryNode(
        tag="iq",
        attrs={"type": "error"},
        content=[BinaryNode(tag="error", attrs={"code": "404", "text": "not-found"})],
    )
    parsed = parse_iq_error(err_node)
    assert parsed["code"] == "404"
    assert parsed["text"] == "not-found"
    assert parsed["numericCode"] == 404

    with pytest.raises(ValueError, match=r"ctx iq failed \(404: not-found\)"):
        assert_iq_result(err_node, "ctx")

    warnings: list[dict[str, Any]] = []

    class _WarnLogger:
        level = "error"

        def trace(self, message: str, context: dict[str, Any] | None = None) -> None:
            pass

        def debug(self, message: str, context: dict[str, Any] | None = None) -> None:
            pass

        def info(self, message: str, context: dict[str, Any] | None = None) -> None:
            pass

        def warn(self, message: str, context: dict[str, Any] | None = None) -> None:
            warnings.append(context or {})

        def error(self, message: str, context: dict[str, Any] | None = None) -> None:
            pass

        def child(
            self, bindings: dict[str, Any], level: str | None = None
        ) -> "_WarnLogger":
            return self

    async def boom(node: BinaryNode, timeout_ms: float) -> BinaryNode:
        raise ValueError("boom")

    with pytest.raises(ValueError, match="boom"):
        await query_with_context(
            boom, _WarnLogger(), "sync.test", iq, 100, {"operation": "x"}
        )
    assert len(warnings) == 1
    assert warnings[0]["context"] == "sync.test"


async def test_orchestrator_resolves_pending_queries_and_answers_ping() -> None:
    sent_nodes: list[BinaryNode] = []

    async def send_node(node: BinaryNode) -> None:
        sent_nodes.append(node)

    orchestrator = WaNodeOrchestrator(
        logger=create_noop_logger(), send_node=send_node, default_timeout_ms=1000
    )

    query_task = asyncio.ensure_future(
        orchestrator.query(
            BinaryNode(
                tag="iq",
                attrs={"to": "s.whatsapp.net", "type": "get", "xmlns": "w:test"},
            )
        )
    )
    await _wait_for(lambda: len(sent_nodes) == 1, "query send did not flush")
    assert len(sent_nodes) == 1
    sent_id = sent_nodes[0].attrs.get("id")
    assert sent_id
    assert orchestrator.has_pending() is True

    assert orchestrator.try_resolve_pending(
        BinaryNode(tag="iq", attrs={"id": sent_id, "type": "result"})
    ) is True

    response = await query_task
    assert response.attrs.get("id") == sent_id
    assert orchestrator.has_pending() is False

    pinged = await orchestrator.handle_incoming_node(
        BinaryNode(
            tag=WA_NODE_TAGS["IQ"],
            attrs={
                "id": "ping-1",
                "from": "s.whatsapp.net",
                "type": WA_IQ_TYPES["GET"],
                "xmlns": WA_XMLNS["WHATSAPP_PING"],
            },
        )
    )
    assert pinged is True
    assert sent_nodes[-1].attrs.get("type") == WA_IQ_TYPES["RESULT"]


async def test_orchestrator_sends_nodes_without_auto_generated_ids() -> None:
    sent_nodes: list[BinaryNode] = []

    async def send_node(node: BinaryNode) -> None:
        sent_nodes.append(node)

    orchestrator = WaNodeOrchestrator(logger=create_noop_logger(), send_node=send_node)
    await orchestrator.send_node(
        BinaryNode(tag="presence", attrs={"name": "Vinicius"}), False
    )
    assert sent_nodes == [BinaryNode(tag="presence", attrs={"name": "Vinicius"})]


async def test_orchestrator_query_timeout_rejects_pending_request() -> None:
    async def send_node(node: BinaryNode) -> None:
        return None

    orchestrator = WaNodeOrchestrator(logger=create_noop_logger(), send_node=send_node)
    with pytest.raises(TimeoutError, match="query timeout"):
        await orchestrator.query(
            BinaryNode(
                tag="iq",
                attrs={"to": "s.whatsapp.net", "type": "get", "xmlns": "w:test"},
            ),
            5,
        )


async def test_orchestrator_mobile_id_format_used_lazily_on_first_send() -> None:
    sent_nodes: list[BinaryNode] = []
    mobile = False

    async def send_node(node: BinaryNode) -> None:
        sent_nodes.append(node)

    orchestrator = WaNodeOrchestrator(
        logger=create_noop_logger(),
        send_node=send_node,
        mobile_iq_id_format=lambda: mobile,
    )
    mobile = True
    await orchestrator.send_node(
        BinaryNode(tag="iq", attrs={"type": "get", "xmlns": "w:test"})
    )
    node_id = sent_nodes[0].attrs.get("id", "")
    assert node_id.startswith("0") and all(
        char in "0123456789abcdef" for char in node_id[1:]
    ), f"id '{node_id}' is not the mobile format"


async def test_orchestrator_web_id_format_when_mobile_thunk_stays_false() -> None:
    sent_nodes: list[BinaryNode] = []

    async def send_node(node: BinaryNode) -> None:
        sent_nodes.append(node)

    orchestrator = WaNodeOrchestrator(
        logger=create_noop_logger(),
        send_node=send_node,
        mobile_iq_id_format=lambda: False,
    )
    await orchestrator.send_node(
        BinaryNode(tag="iq", attrs={"type": "get", "xmlns": "w:test"})
    )
    node_id = sent_nodes[0].attrs.get("id", "")
    assert re.match(r"^\d+\.\d+-\d+$", node_id), f"id '{node_id}' is not the web format"


def test_xml_formatter_escapes_attributes_and_supports_children() -> None:
    xml = format_binary_node_as_xml(
        BinaryNode(
            tag="iq",
            attrs={"id": "id-1", "text": "<'&\">"},
            content=[
                BinaryNode(tag="s", attrs={}, content="<\'&\">"),
                BinaryNode(tag="b", attrs={}, content=bytes([1, 2, 3])),
                BinaryNode(tag="empty", attrs={}, content=[]),
                BinaryNode(tag="none", attrs={}),
            ],
        )
    )
    assert "<iq id='id-1' text='&lt;&apos;&amp;&quot;&gt;'>" in xml
    assert "<s>&lt;&apos;&amp;&quot;&gt;</s>" in xml
    assert "<b>AQID</b>" in xml
    assert "<empty/>" in xml
    assert "<none/>" in xml
