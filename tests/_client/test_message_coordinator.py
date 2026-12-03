"""Message coordinator tests (mirrors ``message-coordinator.test.ts``).

Only the history-sync, media-reupload, session-sync, and media-download
cases live here; group-history-share cases belong to the dispatch
coordinator and group fanout to the group coordinator.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from zapy._client import types as _client_types
from zapy._client.coordinators.message import (
    WaMessageCoordinator,
    WaMessageCoordinatorDeps,
    WaRequestHistorySyncInput,
    WaSyncSignalSessionOptions,
)
from zapy._infra.log import create_noop_logger
from zapy._message.primitives.media_retry import (
    WaMediaRetryRequest,
    WaMediaRetryResult,
)
from zapy._message.types import WaMessagePublishResult, WaSendReceiptInput
from zapy._proto import WAProto_pb2
from zapy._transport.types import BinaryNode


class _PeerDataOperationStub:
    """Records PDO ``send`` calls and mints sequential message ids."""

    def __init__(self) -> None:
        self.send_calls: list[dict[str, Any]] = []
        self.request_calls: list[dict[str, Any]] = []

    async def send(self, request_type: int, body: dict[str, Any]) -> Any:
        self.send_calls.append({"type": request_type, "body": body})
        return _PdoSendResult(message_id=f"mid-{len(self.send_calls)}")

    async def request(
        self, request_type: int, body: dict[str, Any]
    ) -> list[dict[str, Any]]:
        self.request_calls.append({"type": request_type, "body": body})
        return []


class _PdoSendResult:
    def __init__(self, message_id: str) -> None:
        self.message_id = message_id


class _MediaRetryStub:
    """Records media-retry ``request`` calls and replays one canned result."""

    def __init__(self) -> None:
        self.calls: list[WaMediaRetryRequest] = []

    def request(self, input: WaMediaRetryRequest) -> asyncio.Future[WaMediaRetryResult]:
        self.calls.append(input)
        loop = asyncio.get_running_loop()
        future: asyncio.Future[WaMediaRetryResult] = loop.create_future()
        future.set_result(
            WaMediaRetryResult(
                message_id=input.message_id,
                result="success",
                result_code=1,
                direct_path="/v/x",
            )
        )
        return future


def _base_deps(
    peer_data_operation: Any,
    media_retry: Any = None,
    media_transfer: Any = None,
) -> WaMessageCoordinatorDeps:
    return WaMessageCoordinatorDeps(
        message_dispatch=None,  # type: ignore[arg-type]
        media_transfer=media_transfer,
        media_retry=media_retry,
        media_upload_options=None,  # type: ignore[arg-type]
        logger=create_noop_logger(),
        message_store=None,  # type: ignore[arg-type]
        message_secret_store=None,  # type: ignore[arg-type]
        trusted_contact_token=None,  # type: ignore[arg-type]
        emit_addon=lambda event: None,
        mex_socket=None,  # type: ignore[arg-type]
        peer_data_operation=peer_data_operation,
        is_group_history_send_enabled=lambda: True,
        get_ab_prop_number=lambda name: 100,
    )


def _coordinator(
    peer_data_operation: Any,
    media_retry: Any | None = None,
    media_transfer: Any = None,
) -> WaMessageCoordinator:
    return WaMessageCoordinator(
        _base_deps(peer_data_operation, media_retry, media_transfer)
    )


class _DownloadTransfer:
    """Records ``download_and_decrypt`` kwargs and returns canned bytes."""

    def __init__(self, payload: bytes = b"decrypted") -> None:
        self.payload = payload
        self.seen: dict[str, Any] = {}

    async def download_and_decrypt(self, **kwargs: Any) -> bytes:
        self.seen.update(kwargs)
        return self.payload


def _image_message() -> dict[str, Any]:
    return {
        "imageMessage": {
            "directPath": "/d",
            "mediaKey": bytes([1]) * 32,
            "fileSha256": bytes([2]) * 32,
            "fileEncSha256": bytes([3]) * 32,
            "mimetype": "image/jpeg",
        }
    }


async def test_download_returns_decrypted_bytes_via_transfer() -> None:
    transfer = _DownloadTransfer()
    coordinator = _coordinator(_PeerDataOperationStub(), None, transfer)
    data = await coordinator.download(
        _image_message(),
        _client_types.WaDownloadMediaOptions(timeout_ms=1000),
    )
    assert data == b"decrypted"
    assert transfer.seen["direct_path"] == "/d"
    assert transfer.seen["timeout_ms"] == 1000


async def test_download_bytes_buffers_decrypted_media() -> None:
    coordinator = _coordinator(
        _PeerDataOperationStub(), None, _DownloadTransfer(b"raw-bytes")
    )
    assert await coordinator.download_bytes(_image_message()) == b"raw-bytes"


async def test_download_to_file_writes_decrypted_media(
    tmp_path: Any,
) -> None:
    coordinator = _coordinator(
        _PeerDataOperationStub(), None, _DownloadTransfer(b"file-bytes")
    )
    target = tmp_path / "photo.jpg"
    await coordinator.download_to_file(_image_message(), str(target))
    assert target.read_bytes() == b"file-bytes"


async def test_download_raises_without_downloadable_media() -> None:
    coordinator = _coordinator(_PeerDataOperationStub())
    with pytest.raises(ValueError, match="no downloadable media"):
        await coordinator.download({"conversation": "hi"})


_HISTORY_SYNC_ON_DEMAND = int(
    WAProto_pb2.Message.PeerDataOperationRequestType.Value("HISTORY_SYNC_ON_DEMAND")
)


async def test_sends_history_sync_on_demand_with_anchor_fields() -> None:
    pdo = _PeerDataOperationStub()
    coordinator = _coordinator(pdo)

    result = await coordinator.request_history_sync(
        WaRequestHistorySyncInput(
            chat_jid="120363@g.us",
            oldest_msg_id="msgid-1",
            oldest_msg_from_me=True,
            oldest_msg_timestamp_ms=1_700_000_000_000,
            count=25,
        )
    )

    assert result.message_id == "mid-1"
    assert len(pdo.send_calls) == 1
    sent = pdo.send_calls[0]
    assert sent["type"] == _HISTORY_SYNC_ON_DEMAND
    request = sent["body"]["historySyncOnDemandRequest"]
    assert request["chatJid"] == "120363@g.us"
    assert request["oldestMsgId"] == "msgid-1"
    assert request["oldestMsgFromMe"] is True
    assert request["oldestMsgTimestampMs"] == 1_700_000_000_000
    assert request["onDemandMsgCount"] == 25
    assert request["supportInlineResponse"] is True


async def test_omits_optional_anchor_fields_when_not_provided() -> None:
    pdo = _PeerDataOperationStub()
    coordinator = _coordinator(pdo)

    await coordinator.request_history_sync(
        WaRequestHistorySyncInput(chat_jid="5511999999999@s.whatsapp.net")
    )

    request = pdo.send_calls[0]["body"]["historySyncOnDemandRequest"]
    assert "oldestMsgId" not in request
    assert "oldestMsgFromMe" not in request
    assert "oldestMsgTimestampMs" not in request
    assert "onDemandMsgCount" not in request
    assert request["supportInlineResponse"] is True


async def test_rejects_invalid_count_and_timestamp_inputs() -> None:
    pdo = _PeerDataOperationStub()
    coordinator = _coordinator(pdo)

    with pytest.raises(ValueError, match="count must be a positive safe integer"):
        await coordinator.request_history_sync(
            WaRequestHistorySyncInput(chat_jid="a@g.us", count=0)
        )
    with pytest.raises(ValueError, match="count must be a positive safe integer"):
        await coordinator.request_history_sync(
            WaRequestHistorySyncInput(chat_jid="a@g.us", count=1.5)  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError, match="invalid oldestMsgTimestampMs"):
        await coordinator.request_history_sync(
            WaRequestHistorySyncInput(chat_jid="a@g.us", oldest_msg_timestamp_ms=-1)
        )
    assert pdo.send_calls == []


def _incoming_event(
    remote_jid: str,
    message_id: str,
    message: dict[str, Any],
    participant: str | None = "5511@s.whatsapp.net",
    is_group: bool = True,
    is_newsletter: bool = False,
) -> _client_types.WaIncomingMessageEvent:
    return _client_types.WaIncomingMessageEvent(
        key=_client_types.WaIncomingMessageKey(
            remote_jid=remote_jid,
            id=message_id,
            from_me=False,
            is_group=is_group,
            is_broadcast=False,
            is_newsletter=is_newsletter,
            sender_device=0,
            participant=participant,
        ),
        raw_node=BinaryNode(tag="message", attrs={}),
        message=message,
    )


async def test_request_media_reupload_derives_request_from_event() -> None:
    media_retry = _MediaRetryStub()
    coordinator = _coordinator(_PeerDataOperationStub(), media_retry)
    media_key = bytes([3]) * 32

    result = await coordinator.request_media_reupload(
        _incoming_event(
            "120363@g.us",
            "MSG1",
            {"imageMessage": {"directPath": "/v/old", "mediaKey": media_key}},
        )
    )
    assert result.direct_path == "/v/x"

    assert len(media_retry.calls) == 1
    call = media_retry.calls[0]
    assert call.message_id == "MSG1"
    assert call.chat_jid == "120363@g.us"
    assert call.from_me is False
    assert call.participant == "5511@s.whatsapp.net"
    assert call.timeout_ms is None
    assert call.media_key == media_key


async def test_request_media_reupload_rejects_newsletters_and_bare_ids() -> None:
    coordinator = _coordinator(_PeerDataOperationStub(), _MediaRetryStub())

    newsletter = _incoming_event(
        "123@newsletter",
        "MSG1",
        {"imageMessage": {"directPath": "/v/x", "mediaKey": bytes(32)}},
        participant=None,
        is_group=False,
        is_newsletter=True,
    )
    with pytest.raises(ValueError, match="newsletter"):
        coordinator.request_media_reupload(newsletter)

    with pytest.raises(ValueError, match="no downloadable media"):
        coordinator.request_media_reupload(
            _client_types.WaIncomingMessageEvent(
                key=_client_types.WaIncomingMessageKey(
                    remote_jid="123@s.whatsapp.net",
                    id="MSG1",
                    from_me=False,
                ),
                raw_node=BinaryNode(tag="message", attrs={}),
                message={"conversation": "hi"},
            )
        )


class _DispatchStub:
    """Records dispatch calls for the session-sync cases."""

    def __init__(self, reissue_fails: bool = False) -> None:
        self.dispatched: list[dict[str, Any]] = []
        self.reissued: list[str] = []
        self.reissue_fails = reissue_fails

    async def send_message(
        self, to: str, content: Any, options: Any | None = None
    ) -> WaMessagePublishResult:
        raise NotImplementedError("unused in session-sync cases")

    async def send_receipt(self, input: WaSendReceiptInput) -> None:
        raise NotImplementedError("unused in session-sync cases")

    async def sync_signal_session(
        self, jid: str, options: WaSyncSignalSessionOptions
    ) -> None:
        self.dispatched.append({"jid": jid, "options": options})

    async def resolve_group_history_audience(self, group_jid: str, to_jids: Any) -> Any:
        raise NotImplementedError("unused in session-sync cases")

    async def reissue_on_identity_change(self, jid: str) -> None:
        self.reissued.append(jid)
        if self.reissue_fails:
            raise ValueError("reissue failed")


def _sync_coordinator(
    reissue_fails: bool = False,
) -> tuple[WaMessageCoordinator, _DispatchStub]:
    dispatch = _DispatchStub(reissue_fails)
    deps = WaMessageCoordinatorDeps(
        message_dispatch=dispatch,
        media_transfer=None,
        media_retry=None,  # type: ignore[arg-type]
        media_upload_options=None,  # type: ignore[arg-type]
        logger=create_noop_logger(),
        message_store=None,  # type: ignore[arg-type]
        message_secret_store=None,  # type: ignore[arg-type]
        trusted_contact_token=dispatch,
        emit_addon=lambda event: None,
        mex_socket=None,  # type: ignore[arg-type]
        peer_data_operation=_PeerDataOperationStub(),
        is_group_history_send_enabled=lambda: True,
        get_ab_prop_number=lambda name: 100,
    )
    return WaMessageCoordinator(deps), dispatch


_SYNC_JID = "5511999999999@s.whatsapp.net"


async def test_sync_session_without_options_ensures_only() -> None:
    coordinator, dispatch = _sync_coordinator()

    await coordinator.sync_signal_session(_SYNC_JID)

    assert dispatch.dispatched == [
        {"jid": _SYNC_JID, "options": WaSyncSignalSessionOptions()}
    ]
    assert dispatch.reissued == []


async def test_sync_session_force_does_not_reissue_token() -> None:
    coordinator, dispatch = _sync_coordinator()

    await coordinator.sync_signal_session(
        _SYNC_JID, WaSyncSignalSessionOptions(force=True)
    )

    assert dispatch.dispatched == [
        {"jid": _SYNC_JID, "options": WaSyncSignalSessionOptions(force=True)}
    ]
    assert dispatch.reissued == []


async def test_sync_session_reason_identity_reissues_token() -> None:
    coordinator, dispatch = _sync_coordinator()

    await coordinator.sync_signal_session(
        _SYNC_JID, WaSyncSignalSessionOptions(reason_identity=True)
    )
    await asyncio.sleep(0)

    assert dispatch.dispatched == [
        {"jid": _SYNC_JID, "options": WaSyncSignalSessionOptions(reason_identity=True)}
    ]
    assert dispatch.reissued == [_SYNC_JID]


async def test_sync_session_bool_true_behaves_like_reason_identity() -> None:
    coordinator, dispatch = _sync_coordinator()

    await coordinator.sync_signal_session(_SYNC_JID, True)
    await asyncio.sleep(0)

    assert dispatch.dispatched == [
        {"jid": _SYNC_JID, "options": WaSyncSignalSessionOptions(reason_identity=True)}
    ]
    assert dispatch.reissued == [_SYNC_JID]


async def test_sync_session_bool_false_behaves_like_no_options() -> None:
    coordinator, dispatch = _sync_coordinator()

    await coordinator.sync_signal_session(_SYNC_JID, False)

    assert dispatch.dispatched == [
        {"jid": _SYNC_JID, "options": WaSyncSignalSessionOptions(reason_identity=False)}
    ]
    assert dispatch.reissued == []


async def test_sync_session_force_plus_identity_takes_identity_path() -> None:
    coordinator, dispatch = _sync_coordinator()

    await coordinator.sync_signal_session(
        _SYNC_JID, WaSyncSignalSessionOptions(force=True, reason_identity=True)
    )
    await asyncio.sleep(0)

    assert dispatch.dispatched == [
        {
            "jid": _SYNC_JID,
            "options": WaSyncSignalSessionOptions(force=True, reason_identity=True),
        }
    ]
    assert dispatch.reissued == [_SYNC_JID]


async def test_sync_session_does_not_fail_when_reissue_fails() -> None:
    coordinator, _ = _sync_coordinator(reissue_fails=True)

    await coordinator.sync_signal_session(
        _SYNC_JID, WaSyncSignalSessionOptions(reason_identity=True)
    )
    await asyncio.sleep(0)
