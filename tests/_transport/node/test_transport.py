"""Node transport event tests (ported from the ``WaNodeTransport`` TS tests)."""

from __future__ import annotations

import pytest

from zapy._infra.log import create_noop_logger
from zapy._transport.binary import encode_binary_node_stanza
from zapy._transport.node.transport import WaNodeTransport
from zapy._transport.types import BinaryNode


async def test_transport_binds_comms_and_emits_frame_and_node_events() -> None:
    sent_frames: list[bytes] = []
    node_out: list[BinaryNode] = []
    frame_out: list[bytes] = []

    async def send_frame(frame: bytes) -> None:
        sent_frames.append(bytes(frame))

    class _Comms:
        async def send_frame(self, frame: bytes) -> None:
            await send_frame(frame)

    transport = WaNodeTransport(create_noop_logger())
    transport.on("node_out", lambda node, frame: node_out.append(node))
    transport.on("frame_out", frame_out.append)
    transport.bind_comms(_Comms())

    outbound = BinaryNode(
        tag="iq",
        attrs={"type": "get", "to": "s.whatsapp.net", "xmlns": "w:test", "id": "iq-1"},
    )
    await transport.send_node(outbound)

    assert len(sent_frames) == 1
    assert len(node_out) == 1
    assert len(frame_out) == 1
    assert sent_frames[0] == frame_out[0]
    assert node_out[0].attrs["id"] == "iq-1"


async def test_transport_dispatches_incoming_frames_and_handles_decode_errors() -> None:
    node_in: list[BinaryNode] = []
    frame_in: list[bytes] = []
    decode_errors: list[Exception] = []
    transport = WaNodeTransport(create_noop_logger())
    transport.on("node_in", lambda node, frame: node_in.append(node))
    transport.on("frame_in", frame_in.append)
    transport.on("decode_error", lambda error, frame: decode_errors.append(error))

    inbound = BinaryNode(tag="iq", attrs={"id": "in-1", "type": "result"})
    frame = encode_binary_node_stanza(inbound)
    seen: list[BinaryNode] = []
    await transport.dispatch_incoming_frame(frame, seen.append)

    assert len(frame_in) == 1
    assert len(node_in) == 1
    assert len(seen) == 1
    assert seen[0].attrs["id"] == "in-1"

    await transport.dispatch_incoming_frame(bytes([255]), lambda node: None)
    assert len(decode_errors) == 1

    def _boom(node: BinaryNode) -> None:
        raise AssertionError("stream end should not reach onNode")

    await transport.dispatch_incoming_frame(bytes([2]), _boom)
    assert len(decode_errors) == 1


async def test_transport_throws_when_sending_without_comms() -> None:
    transport = WaNodeTransport(create_noop_logger())
    with pytest.raises(ValueError, match="comms is not connected"):
        await transport.send_node(
            BinaryNode(
                tag="iq",
                attrs={"to": "s.whatsapp.net", "type": "get", "xmlns": "w:test"},
            )
        )
