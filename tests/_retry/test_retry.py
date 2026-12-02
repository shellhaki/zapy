"""Port of ``src/retry/__tests__/retry.test.ts``."""

from __future__ import annotations

import time
from typing import Any

import pytest

from zapy._infra.log import Logger, create_noop_logger
from zapy._retry.codec import decode_retry_replay_payload, encode_retry_replay_payload
from zapy._retry.constants import RETRY_REASON
from zapy._retry.parse import parse_retry_receipt_request, pick_retry_state_max
from zapy._retry.reason import map_retry_reason_from_error
from zapy._retry.replay import WaRetryReplayService, WaRetryReplayServiceOptions
from zapy._signal.types import SignalAddress
from zapy._retry.types import (
    WaRetryEncryptedReplayPayload,
    WaRetryOpaqueNodeReplayPayload,
    WaRetryOutboundMessageRecord,
    WaRetryPlaintextReplayPayload,
)
from zapy._transport.node.builders.retry import (
    RetryKey,
    RetryKeyBundle,
    RetryReceiptNodeInput,
    build_retry_receipt_node,
)
from zapy._transport.types import BinaryNode


def _recording_logger(warnings: list[str] | None = None) -> Logger:
    base = create_noop_logger()

    class _Logger:
        def __init__(self) -> None:
            self._warnings = warnings if warnings is not None else []

        @property
        def level(self) -> str:
            return base.level

        def trace(self, message: str, context: dict[str, Any] | None = None) -> None:
            pass

        def debug(self, message: str, context: dict[str, Any] | None = None) -> None:
            pass

        def info(self, message: str, context: dict[str, Any] | None = None) -> None:
            pass

        def warn(self, message: str, context: dict[str, Any] | None = None) -> None:
            self._warnings.append(str(message))

        def error(self, message: str, context: dict[str, Any] | None = None) -> None:
            pass

        def child(self, bindings: dict[str, Any], level: str | None = None) -> Logger:
            return base.child(bindings, level)

    return _Logger()


class _FakeMessageClient:
    def __init__(self) -> None:
        self.encrypted_calls: list[Any] = []
        self.node_calls: list[BinaryNode] = []

    def send_encrypted(self, message_input: Any) -> None:
        self.encrypted_calls.append(message_input)

    def send_message_node(self, node: BinaryNode) -> None:
        self.node_calls.append(node)


class _FakeProtocol:
    def __init__(self, enc_type: str = "msg") -> None:
        self.enc_type = enc_type

    async def encrypt_message(
        self, address: SignalAddress, plaintext: bytes | bytearray
    ) -> Any:
        from zapy._signal.session.protocol import EncryptResult

        return EncryptResult(
            type=self.enc_type, ciphertext=bytes([9, 9]), base_key=None
        )


class _FakeResolver:
    async def ensure_session(self, address: Any, jid: str) -> None:
        return None


def _service(
    client: _FakeMessageClient,
    protocol: _FakeProtocol,
    warnings: list[str] | None = None,
    **options: Any,
) -> WaRetryReplayService:
    return WaRetryReplayService(
        WaRetryReplayServiceOptions(
            logger=_recording_logger(warnings),
            message_client=client,
            signal_protocol=protocol,
            session_resolver=_FakeResolver(),
            get_current_credentials=lambda: None,
            **options,
        )
    )


def _outbound(
    message_id: str, payload: Any, *, to_jid: str = "target@s.whatsapp.net"
) -> WaRetryOutboundMessageRecord:
    now_ms = int(time.time() * 1000)
    return WaRetryOutboundMessageRecord(
        message_id=message_id,
        to_jid=to_jid,
        replay_mode=payload.mode,
        replay_payload=encode_retry_replay_payload(payload),
        state="pending",
        updated_at_ms=now_ms,
        expires_at_ms=now_ms + 60_000,
    )


def test_retry_replay_payload_codec_round_trips_supported_modes() -> None:
    plaintext = WaRetryPlaintextReplayPayload(
        mode="plaintext",
        to="5511@s.whatsapp.net",
        type="text",
        plaintext=bytes([1, 2, 3]),
    )
    assert (
        decode_retry_replay_payload(encode_retry_replay_payload(plaintext)) == plaintext
    )

    encrypted = WaRetryEncryptedReplayPayload(
        mode="encrypted",
        to="5511@s.whatsapp.net",
        type="text",
        enc_type="pkmsg",
        ciphertext=bytes([4, 5]),
        participant="5511:2@s.whatsapp.net",
    )
    assert (
        decode_retry_replay_payload(encode_retry_replay_payload(encrypted)) == encrypted
    )

    opaque = WaRetryOpaqueNodeReplayPayload(mode="opaque_node", node=bytes([9, 9]))
    assert decode_retry_replay_payload(encode_retry_replay_payload(opaque)) == opaque


def test_retry_replay_payload_rejects_legacy_json_format() -> None:
    import json

    legacy = json.dumps(
        {
            "mode": "plaintext",
            "to": "5511@s.whatsapp.net",
            "type": "text",
            "plaintext": "AQID",
        }
    ).encode("utf-8")
    with pytest.raises(ValueError, match="unsupported codec version"):
        decode_retry_replay_payload(legacy)


def test_retry_state_ranking_and_reason_mapping() -> None:
    assert pick_retry_state_max("pending", "read") == "read"
    assert pick_retry_state_max("played", "delivered") == "played"

    assert (
        map_retry_reason_from_error(ValueError("No session found"))
        == RETRY_REASON["SignalErrorNoSession"]
    )
    assert (
        map_retry_reason_from_error(ValueError("invalid signature data"))
        == RETRY_REASON["SignalErrorInvalidSignature"]
    )
    assert (
        map_retry_reason_from_error(ValueError("message too far in future"))
        == RETRY_REASON["SignalErrorFutureMessage"]
    )
    assert (
        map_retry_reason_from_error(
            ValueError("sender key message is too far in future")
        )
        == RETRY_REASON["SignalErrorFutureMessage"]
    )
    assert (
        map_retry_reason_from_error(ValueError("invalid message mac"))
        == RETRY_REASON["SignalErrorBadMac"]
    )
    assert map_retry_reason_from_error(ValueError("totally unknown error")) is None


def test_retry_receipt_parser_validates_and_decodes_built_nodes() -> None:
    node = build_retry_receipt_node(
        RetryReceiptNodeInput(
            stanza_id="stanza-1",
            to="me@s.whatsapp.net",
            participant="peer:2@s.whatsapp.net",
            original_msg_id="m1",
            retry_count=2,
            t="100",
            registration_id=321,
            error=RETRY_REASON["SignalErrorBadMac"],
            keys=RetryKeyBundle(
                identity=bytes([1]) * 32,
                key=RetryKey(id=9, public_key=bytes([2]) * 32),
                skey=RetryKey(
                    id=10, public_key=bytes([3]) * 32, signature=bytes([4]) * 64
                ),
                device_identity=bytes([7]),
            ),
        )
    )
    inbound = BinaryNode(
        tag=node.tag,
        attrs={
            **node.attrs,
            "from": "peer@s.whatsapp.net",
            "offline": "1",
            "is_lid": "true",
        },
        content=node.content,
    )

    parsed = parse_retry_receipt_request(
        inbound, expected_to_jids=["me@s.whatsapp.net"]
    )
    assert parsed is not None
    assert parsed.stanza_id == "stanza-1"
    assert parsed.retry_count == 2
    assert parsed.reg_id == 321
    assert parsed.key_bundle is not None
    assert parsed.key_bundle.skey.id == 10
    assert parsed.offline is True
    assert parsed.is_lid is True

    tampered = BinaryNode(
        tag=node.tag,
        attrs={**inbound.attrs, "to": "other@s.whatsapp.net"},
        content=node.content,
    )
    with pytest.raises(ValueError, match="does not match local device"):
        parse_retry_receipt_request(tampered, expected_to_jids=["me@s.whatsapp.net"])

    with pytest.raises(ValueError, match=r"missing id/from attrs"):
        parse_retry_receipt_request(
            BinaryNode(
                tag="receipt", attrs={"type": "retry", "from": "a@s.whatsapp.net"}
            )
        )


async def test_replay_service_resends_plaintext_on_matching_requester() -> None:
    client = _FakeMessageClient()
    service = _service(client, _FakeProtocol())
    outbound = _outbound(
        "m-plain-1",
        WaRetryPlaintextReplayPayload(
            mode="plaintext",
            to="5511999999999@s.whatsapp.net",
            type="text",
            plaintext=bytes([1, 2, 3]),
        ),
    )
    result = await service.resend_outbound_message(
        outbound, "5511999999999:2@s.whatsapp.net", 2
    )
    assert result == "resent"
    assert len(client.encrypted_calls) == 1
    assert len(client.node_calls) == 0
    assert client.encrypted_calls[0].enc_count == 2


async def test_replay_service_accepts_raw_replay_payloads() -> None:
    client = _FakeMessageClient()
    service = _service(client, _FakeProtocol())
    now_ms = int(time.time() * 1000)
    outbound = WaRetryOutboundMessageRecord(
        message_id="m-plain-raw",
        to_jid="5511999999999@s.whatsapp.net",
        replay_mode="plaintext",
        replay_payload=WaRetryPlaintextReplayPayload(
            mode="plaintext",
            to="5511999999999@s.whatsapp.net",
            type="text",
            plaintext=bytes([1, 2, 3]),
        ),
        state="pending",
        updated_at_ms=now_ms,
        expires_at_ms=now_ms + 60_000,
    )
    result = await service.resend_outbound_message(
        outbound, "5511999999999:2@s.whatsapp.net", 1
    )
    assert result == "resent"
    assert len(client.encrypted_calls) == 1
    assert client.encrypted_calls[0].enc_count == 1


async def test_replay_service_rejects_plaintext_destination_mismatch() -> None:
    client = _FakeMessageClient()
    service = _service(client, _FakeProtocol())
    outbound = _outbound(
        "m-plain-2",
        WaRetryPlaintextReplayPayload(
            mode="plaintext",
            to="5511888888888@s.whatsapp.net",
            type="text",
            plaintext=bytes([1]),
        ),
    )
    result = await service.resend_outbound_message(
        outbound, "5511999999999:2@s.whatsapp.net", 1
    )
    assert result == "ineligible"


async def test_replay_service_group_plaintext_omits_device_identity() -> None:
    client = _FakeMessageClient()
    warnings: list[str] = []
    protocol = _FakeProtocol(enc_type="pkmsg")
    service = _service(client, protocol, warnings)
    outbound = _outbound(
        "m-group-1",
        WaRetryPlaintextReplayPayload(
            mode="plaintext",
            to="123456@g.us",
            type="text",
            plaintext=bytes([1, 2, 3, 4]),
        ),
    )
    result = await service.resend_outbound_message(
        outbound, "5511999999999:2@s.whatsapp.net", 1
    )
    assert result == "resent"
    assert any("missing signed identity" in message for message in warnings)
    assert len(client.node_calls) == 1
    assert isinstance(client.node_calls[0].content, list)
    assert not any(
        child.tag == "device-identity" for child in client.node_calls[0].content
    )

    client.node_calls.clear()
    protocol.enc_type = "msg"
    result = await service.resend_outbound_message(
        outbound, "5511999999999:2@s.whatsapp.net", 1
    )
    assert result == "resent"
    assert len(client.node_calls) == 1
    assert client.node_calls[0].attrs.get("id") == "m-group-1"
    assert (
        client.node_calls[0].attrs.get("participant")
        == "5511999999999:2@s.whatsapp.net"
    )
    assert "device_fanout" not in client.node_calls[0].attrs
    assert isinstance(client.node_calls[0].content, list)
    assert client.node_calls[0].content[0].tag == "enc"
    assert client.node_calls[0].content[0].attrs.get("type") == "msg"
    assert client.node_calls[0].content[0].attrs.get("count") == "1"


async def test_replay_service_group_pkmsg_mobile_primary_stays_quiet() -> None:
    client = _FakeMessageClient()
    warnings: list[str] = []
    service = _service(
        client,
        _FakeProtocol(enc_type="pkmsg"),
        warnings,
        is_mobile_primary=lambda: True,
    )
    outbound = _outbound(
        "m-group-mobile",
        WaRetryPlaintextReplayPayload(
            mode="plaintext",
            to="123456@g.us",
            type="text",
            plaintext=bytes([1, 2, 3, 4]),
        ),
    )
    result = await service.resend_outbound_message(
        outbound, "5511999999999:2@s.whatsapp.net", 1
    )
    assert result == "resent"
    assert len(client.node_calls) == 1
    assert isinstance(client.node_calls[0].content, list)
    assert not any(
        child.tag == "device-identity" for child in client.node_calls[0].content
    )
    assert not any("missing signed identity" in message for message in warnings)


async def test_replay_service_encrypted_skmsg_is_ineligible() -> None:
    client = _FakeMessageClient()
    service = _service(client, _FakeProtocol())
    outbound = _outbound(
        "m-enc-skm",
        WaRetryEncryptedReplayPayload(
            mode="encrypted",
            to="5511999999999@s.whatsapp.net",
            type="text",
            enc_type="skmsg",
            ciphertext=bytes([1]),
        ),
    )
    result = await service.resend_outbound_message(
        outbound, "5511999999999:2@s.whatsapp.net", 1
    )
    assert result == "ineligible"
    assert client.encrypted_calls == []
