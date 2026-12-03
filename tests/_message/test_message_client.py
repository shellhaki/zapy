"""Port of the ``WaMessageClient`` behaviors (plus the ack-helper unit test)."""

from __future__ import annotations

from collections.abc import Sequence

import pytest

from zapy._infra.log import create_noop_logger
from zapy._message.client import (
    MessagePublishNackError,
    WaEncryptedMessageInput,
    WaMessageClient,
    WaMessagePublishOptions,
    WaSendReceiptInput,
    describe_ack_node,
    is_ack_or_receipt_node,
    is_negative_ack_node,
    is_retryable_negative_ack,
)
from zapy._transport.types import BinaryNode

_LOGGER = create_noop_logger()


def _node(tag: str, attrs: dict[str, str]) -> BinaryNode:
    return BinaryNode(tag=tag, attrs=dict(attrs))


def _message_node(**attrs: str) -> BinaryNode:
    merged = {"to": "5511999999999@s.whatsapp.net", "type": "text", "id": "MSG1"}
    merged.update(attrs)
    return BinaryNode(tag="message", attrs=merged)


def _client(
    script: Sequence[BinaryNode | Exception],
    sent: list[BinaryNode],
    *,
    max_attempts: int = 3,
    retry_delay_ms: float = 1,
) -> WaMessageClient:
    calls = {"index": 0}

    async def query(node: BinaryNode, timeout_ms: float | None) -> BinaryNode:
        assert node.tag == "message"
        assert timeout_ms == 10_000
        outcome = script[calls["index"]]
        calls["index"] += 1
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def send_node(node: BinaryNode) -> None:
        sent.append(node)

    return WaMessageClient(
        logger=_LOGGER,
        send_node=send_node,
        query=query,
        default_ack_timeout_ms=10_000,
        default_max_attempts=max_attempts,
        default_retry_delay_ms=retry_delay_ms,
    )


def _ack(attrs: dict[str, str]) -> BinaryNode:
    return _node("ack", attrs)


def test_ack_helpers_classify_receipt_and_retryability() -> None:
    ack_node = _ack({"id": "1", "type": "error", "code": "500"})
    receipt_node = _node("receipt", {"id": "2"})

    assert is_ack_or_receipt_node(ack_node) is True
    assert is_ack_or_receipt_node(receipt_node) is True
    assert is_negative_ack_node(ack_node) is True
    assert is_retryable_negative_ack(ack_node) is True
    assert "id=1" in describe_ack_node(ack_node)


def test_ack_helpers_reject_plain_acks_and_unknown_tags() -> None:
    assert is_negative_ack_node(_ack({"id": "1"})) is False
    assert is_negative_ack_node(_node("message", {"id": "1"})) is False
    assert is_ack_or_receipt_node(_node("message", {"id": "1"})) is False
    assert is_retryable_negative_ack(_ack({"type": "ok"})) is False
    assert is_retryable_negative_ack(_ack({"type": "wait"})) is True
    assert is_retryable_negative_ack(_ack({"type": "retry"})) is True
    assert is_retryable_negative_ack(_ack({"type": "timeout"})) is True
    assert is_retryable_negative_ack(_node("error", {"code": "500"})) is True
    assert (
        describe_ack_node(_ack({"class": "error", "error": "404"}))
        == "tag=ack class=error error=404"
    )


async def test_publish_node_returns_ack_metadata_on_first_attempt() -> None:
    sent: list[BinaryNode] = []
    client = _client(
        [_ack({"id": "A", "t": "12", "phash": "ph", "addressing_mode": "lid"})],
        sent,
    )
    result = await client.publish_node(_message_node())
    assert result.id == "A"
    assert result.attempts == 1
    assert result.ack_node is not None and result.ack_node.attrs["id"] == "A"
    assert result.ack is not None
    assert result.ack.t == "12"
    assert result.ack.phash == "ph"
    assert result.ack.addressing_mode == "lid"
    assert result.ack.refresh_lid is False
    assert result.ack.count is None
    assert result.ack.error is None
    assert sent == []


async def test_publish_node_retries_timeout_errors_then_succeeds() -> None:
    sent: list[BinaryNode] = []
    client = _client(
        [TimeoutError("socket closed"), _ack({"id": "B"})],
        sent,
    )
    result = await client.publish_node(_message_node())
    assert result.id == "B"
    assert result.attempts == 2


async def test_publish_node_retries_retryable_nack_then_succeeds() -> None:
    sent: list[BinaryNode] = []
    client = _client(
        [_ack({"id": "C", "type": "error", "code": "503"}), _ack({"id": "C"})],
        sent,
    )
    result = await client.publish_node(_message_node())
    assert result.attempts == 2
    assert result.ack_node is not None
    assert result.ack_node.attrs.get("code") is None


async def test_publish_node_raises_non_retryable_nack_without_retry() -> None:
    sent: list[BinaryNode] = []
    client = _client([_ack({"id": "D", "type": "error", "code": "400"})], sent)
    with pytest.raises(MessagePublishNackError, match="negative publish ack"):
        await client.publish_node(_message_node())


async def test_publish_node_exhausts_attempts_and_raises_last_error() -> None:
    sent: list[BinaryNode] = []
    client = _client(
        [TimeoutError("timeout 1"), TimeoutError("timeout 2")],
        sent,
        max_attempts=2,
    )
    with pytest.raises(TimeoutError, match="timeout 2"):
        await client.publish_node(_message_node())


async def test_publish_node_rejects_invalid_tag_and_options() -> None:
    sent: list[BinaryNode] = []
    client = _client([], sent)
    with pytest.raises(ValueError, match="invalid node tag for message publish"):
        await client.publish_node(_node("receipt", {"id": "X"}))
    with pytest.raises(ValueError, match="invalid message publish options"):
        await client.publish_node(
            _message_node(), WaMessagePublishOptions(max_attempts=0)
        )
    with pytest.raises(ValueError, match="invalid message publish options"):
        await client.publish_node(
            _message_node(), WaMessagePublishOptions(ack_timeout_ms=0)
        )


async def test_publish_node_rejects_missing_id_and_unexpected_response() -> None:
    sent: list[BinaryNode] = []
    client = _client([_ack({})], sent, max_attempts=1)
    with pytest.raises(ValueError, match="message publish ack node missing id"):
        await client.publish_node(_message_node())

    client2 = _client([_node("message", {"id": "E"})], sent, max_attempts=1)
    with pytest.raises(ValueError, match="unexpected publish response"):
        await client2.publish_node(_message_node())


async def test_publish_node_extracts_full_ack_metadata() -> None:
    sent: list[BinaryNode] = []
    client = _client(
        [
            _node(
                "receipt",
                {
                    "id": "F",
                    "t": "7",
                    "sync": "s",
                    "phash": "p",
                    "addressing_mode": "pn",
                    "refresh_lid": "true",
                    "count": "3",
                    "error": "421",
                },
            )
        ],
        sent,
    )
    result = await client.publish_node(_message_node())
    assert result.ack is not None
    assert result.ack.addressing_mode == "pn"
    assert result.ack.refresh_lid is True
    assert result.ack.count == 3
    assert result.ack.error == 421


async def test_publish_node_drops_unknown_addressing_mode() -> None:
    sent: list[BinaryNode] = []
    client = _client([_ack({"id": "G", "addressing_mode": "bogus"})], sent)
    result = await client.publish_node(_message_node())
    assert result.ack is not None
    assert result.ack.addressing_mode is None


async def test_publish_encrypted_builds_envelope_with_optional_nodes() -> None:
    sent: list[BinaryNode] = []
    seen: list[BinaryNode] = []

    async def query(node: BinaryNode, timeout_ms: float | None) -> BinaryNode:
        seen.append(node)
        return _ack({"id": "ENC1"})

    client = WaMessageClient(
        logger=_LOGGER,
        send_node=sent.append,
        query=query,
        default_max_attempts=1,
        default_retry_delay_ms=0,
    )
    meta = BinaryNode(tag="meta", attrs={"key": "v"})
    privacy = BinaryNode(tag="tctoken", attrs={})
    result = await client.publish_encrypted(
        WaEncryptedMessageInput(
            to="5511999999999@s.whatsapp.net",
            enc_type="pkmsg",
            ciphertext=b"\x01\x02",
            enc_count=2,
            mediatype="image",
            id="ENC1",
            device_identity=b"\x03",
            meta_node=meta,
            privacy_token_node=privacy,
        )
    )
    assert result.id == "ENC1"
    node = seen[0]
    assert node.tag == "message"
    assert node.attrs["to"] == "5511999999999@s.whatsapp.net"
    assert node.attrs["id"] == "ENC1"
    assert node.attrs["type"] == "text"
    assert isinstance(node.content, list) and len(node.content) == 4
    enc = node.content[0]
    assert enc.tag == "enc"
    assert enc.attrs == {"v": "2", "type": "pkmsg", "mediatype": "image", "count": "2"}
    assert enc.content == b"\x01\x02"
    assert node.content[1].tag == "device-identity"
    assert node.content[2] is meta
    assert node.content[3] is privacy


async def test_publish_encrypted_omits_zero_count_and_defaults_type() -> None:
    seen: list[BinaryNode] = []

    async def query(node: BinaryNode, timeout_ms: float | None) -> BinaryNode:
        seen.append(node)
        return _ack({"id": "E2"})

    client = WaMessageClient(
        logger=_LOGGER,
        send_node=lambda node: None,
        query=query,
        default_max_attempts=1,
        default_retry_delay_ms=0,
    )
    await client.publish_encrypted(
        WaEncryptedMessageInput(
            to="x@s.whatsapp.net",
            enc_type="msg",
            ciphertext=b"z",
            enc_count=0,
            type="media",
        )
    )
    enc = seen[0].content
    assert isinstance(enc, list)
    assert enc[0].attrs == {"v": "2", "type": "msg"}
    assert seen[0].attrs["type"] == "media"


def test_send_message_node_rejects_invalid_tag_and_sends() -> None:
    sent: list[BinaryNode] = []
    client = _client([], sent)
    with pytest.raises(ValueError, match="invalid node tag for message send"):
        client.send_message_node(_node("ack", {"id": "X"}))
    node = _message_node()
    client.send_message_node(node)
    assert sent == [node]


def test_send_encrypted_sends_envelope_without_ack() -> None:
    sent: list[BinaryNode] = []
    client = _client([], sent)
    client.send_encrypted(
        WaEncryptedMessageInput(
            to="x@s.whatsapp.net", enc_type="skmsg", ciphertext=b"q"
        )
    )
    assert len(sent) == 1
    assert sent[0].tag == "message"


def test_send_receipt_builds_outbound_receipt_with_list() -> None:
    sent: list[BinaryNode] = []
    client = _client([], sent)
    client.send_receipt(
        WaSendReceiptInput(
            to="5511999999999@s.whatsapp.net",
            id="R1",
            type="read",
            participant="p@g.us",
            list_ids=("R1", "R2", "R3"),
        )
    )
    assert len(sent) == 1
    node = sent[0]
    assert node.tag == "receipt"
    assert node.attrs["id"] == "R1"
    assert node.attrs["type"] == "read"
    assert node.attrs["participant"] == "p@g.us"
    assert isinstance(node.content, list) and len(node.content) == 1
    list_node = node.content[0]
    assert list_node.tag == "list"
    assert isinstance(list_node.content, list)
    assert [item.attrs["id"] for item in list_node.content] == ["R2", "R3"]


def test_send_receipt_defaults_to_read_type() -> None:
    sent: list[BinaryNode] = []
    client = _client([], sent)
    client.send_receipt(WaSendReceiptInput(to="x@s.whatsapp.net", id="R9"))
    assert sent[0].attrs["type"] == "read"
    assert sent[0].content is None
