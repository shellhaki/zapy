"""Group-history share tests (message-scoped cases of ``group-history-send.test.ts``).

``shareGroupHistory`` spends a real CDN upload in the oracle; here the
module-level ``upload_media`` seam is monkeypatched because the media layer
(encryption plus ``upload_media`` itself) is still unported. Every
coordinator-level assertion — validation order, audience errors, bundle
metadata, the notice fallback — runs against the real coordinator logic, and
``encode_group_history_bundle`` is the real implementation.
"""

from __future__ import annotations

import hashlib
from types import SimpleNamespace
from typing import Any

import pytest

from zapy._client.coordinators import message as _message_module
from zapy._client.coordinators.message import (
    WaMessageCoordinator,
    WaMessageCoordinatorDeps,
    WaShareGroupHistoryInput,
)
from zapy._client.coordinators.message_dispatch import WaGroupHistoryAudience
from zapy._infra.log import create_noop_logger
from zapy._message.messaging.messages import WaMediaMessageOptions
from zapy._message.types import WaMessagePublishResult

_GROUP = "120363000000000000@g.us"
_ME = "5511777777777@s.whatsapp.net"
_ALICE = "5511999999999@s.whatsapp.net"
_BOB = "5511888888888@s.whatsapp.net"
_CAROL = "5511666666666@s.whatsapp.net"


class _Clock:
    def now_seconds(self) -> int:
        return 1_700_000_000

    def now_ms(self) -> int:
        return 1_700_000_000_000


class _DispatchStub:
    """Records sends and replays canned audience splits."""

    def __init__(
        self,
        audience: WaGroupHistoryAudience | None = None,
        fail_notice_send: bool = False,
    ) -> None:
        self.audience = audience
        self.fail_notice_send = fail_notice_send
        self.sent: list[dict[str, Any]] = []

    async def send_message(
        self, to: str, content: Any, options: Any | None = None
    ) -> WaMessagePublishResult:
        if (
            self.fail_notice_send
            and isinstance(content, dict)
            and ("messageHistoryNotice" in content)
        ):
            raise ValueError("notice rejected")
        self.sent.append({"to": to, "content": content})
        return WaMessagePublishResult(id=f"sent-{len(self.sent)}")

    async def send_receipt(self, input: Any) -> None:
        raise NotImplementedError("unused in history-share cases")

    async def sync_signal_session(self, jid: str, options: Any) -> None:
        raise NotImplementedError("unused in history-share cases")

    async def resolve_group_history_audience(
        self, group_jid: str, to_jids: Any
    ) -> WaGroupHistoryAudience:
        if self.audience is not None:
            return self.audience
        return WaGroupHistoryAudience(
            history_receivers=(_ALICE,),
            non_history_receivers=(_BOB,),
            unknown_jids=(),
            requested_self=False,
            addressing_mode="pn",
        )


class _StoreStub:
    """Mailbox stub replaying canned stored-message rows."""

    def __init__(self, records: list[Any]) -> None:
        self.records = records

    async def list_by_thread(
        self, thread_jid: str, limit: int | None = None
    ) -> list[Any]:
        return self.records


def _upload_calls() -> list[dict[str, Any]]:
    return []


def _fake_upload_media(calls: list[dict[str, Any]]) -> Any:
    async def _upload(options: Any, media_input: Any) -> Any:
        calls.append({"options": options, "input": media_input})
        return SimpleNamespace(
            url="https://mmg.example/x",
            direct_path="/mms/x",
            media_key=bytes(range(32)),
            file_sha256=hashlib.sha256(b"x").digest(),
            file_enc_sha256=hashlib.sha256(b"y").digest(),
            file_length=10,
        )

    return _upload


def _base_deps(
    dispatch: _DispatchStub,
    records: list[Any] | None = None,
    group_history_send_enabled: bool = True,
) -> WaMessageCoordinatorDeps:
    return WaMessageCoordinatorDeps(
        message_dispatch=dispatch,
        media_transfer=None,
        media_retry=None,  # type: ignore[arg-type]
        media_upload_options=WaMediaMessageOptions(
            logger=create_noop_logger(), server_clock=_Clock()
        ),
        logger=create_noop_logger(),
        message_store=_StoreStub(records or []),  # type: ignore[arg-type]
        message_secret_store=None,  # type: ignore[arg-type]
        trusted_contact_token=None,  # type: ignore[arg-type]
        emit_addon=lambda event: None,
        mex_socket=None,  # type: ignore[arg-type]
        peer_data_operation=None,  # type: ignore[arg-type]
        is_group_history_send_enabled=lambda: group_history_send_enabled,
        get_ab_prop_number=lambda name: 100,
    )


def _coordinator(
    monkeypatch: pytest.MonkeyPatch,
    dispatch: _DispatchStub | None = None,
    records: list[Any] | None = None,
    group_history_send_enabled: bool = True,
) -> tuple[WaMessageCoordinator, _DispatchStub, list[dict[str, Any]]]:
    active = dispatch if dispatch is not None else _DispatchStub()
    uploads = _upload_calls()
    monkeypatch.setattr(_message_module, "upload_media", _fake_upload_media(uploads))
    return (
        WaMessageCoordinator(_base_deps(active, records, group_history_send_enabled)),
        active,
        uploads,
    )


async def test_refuses_to_spend_upload_when_account_not_allowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coordinator, dispatch, uploads = _coordinator(
        monkeypatch, group_history_send_enabled=False
    )

    with pytest.raises(ValueError, match="group_history_send is off"):
        await coordinator.share_group_history(
            _GROUP, WaShareGroupHistoryInput(to_jids=(_ALICE,))
        )

    assert dispatch.sent == []
    assert uploads == []


async def test_rejects_sharing_with_this_account_itself(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dispatch = _DispatchStub(
        WaGroupHistoryAudience(
            history_receivers=(),
            non_history_receivers=(
                _ALICE,
                _BOB,
            ),
            unknown_jids=(),
            requested_self=True,
            addressing_mode="pn",
        )
    )
    coordinator, _, _ = _coordinator(monkeypatch, dispatch)

    with pytest.raises(ValueError, match="with this account itself"):
        await coordinator.share_group_history(
            _GROUP, WaShareGroupHistoryInput(to_jids=(_ME,))
        )


async def test_names_addressing_mode_when_recipient_does_not_match(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dispatch = _DispatchStub(
        WaGroupHistoryAudience(
            history_receivers=(),
            non_history_receivers=("111@lid",),
            unknown_jids=(_ALICE,),
            requested_self=False,
            addressing_mode="lid",
        )
    )
    coordinator, _, _ = _coordinator(monkeypatch, dispatch)

    with pytest.raises(ValueError, match="addressing mode: lid"):
        await coordinator.share_group_history(
            _GROUP, WaShareGroupHistoryInput(to_jids=(_ALICE,))
        )


async def test_reports_delivered_bundle_even_when_notice_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dispatch = _DispatchStub(fail_notice_send=True)
    coordinator, _, _ = _coordinator(monkeypatch, dispatch)

    result = await coordinator.share_group_history(
        _GROUP,
        WaShareGroupHistoryInput(
            to_jids=(_ALICE,),
            messages=(
                {
                    "key": {"id": "M1", "remoteJid": _GROUP},
                    "message": {"conversation": "x"},
                },
            ),
        ),
    )

    assert result.bundle_message_id == "sent-1"
    assert result.notice_message_id is None
    assert len(dispatch.sent) == 1


async def test_rejects_non_group_jid(monkeypatch: pytest.MonkeyPatch) -> None:
    coordinator, _, _ = _coordinator(monkeypatch)

    with pytest.raises(ValueError, match="requires a group jid"):
        await coordinator.share_group_history(
            _ALICE, WaShareGroupHistoryInput(to_jids=(_BOB,))
        )


async def test_rejects_non_positive_count(monkeypatch: pytest.MonkeyPatch) -> None:
    coordinator, _, _ = _coordinator(monkeypatch)

    for count in (0, -1, 1.5, float("nan")):
        with pytest.raises(ValueError, match="count must be a positive safe integer"):
            await coordinator.share_group_history(
                _GROUP,
                WaShareGroupHistoryInput(to_jids=(_ALICE,), count=count),  # type: ignore[arg-type]
            )


async def test_rejects_empty_recipient_list(monkeypatch: pytest.MonkeyPatch) -> None:
    coordinator, _, _ = _coordinator(monkeypatch)

    with pytest.raises(ValueError, match="at least one recipient"):
        await coordinator.share_group_history(
            _GROUP, WaShareGroupHistoryInput(to_jids=())
        )


async def test_refuses_recipients_who_are_not_group_members(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dispatch = _DispatchStub(
        WaGroupHistoryAudience(
            history_receivers=(_ALICE,),
            non_history_receivers=(_BOB,),
            unknown_jids=(_CAROL,),
            requested_self=False,
            addressing_mode="pn",
        )
    )
    coordinator, _, _ = _coordinator(monkeypatch, dispatch)

    with pytest.raises(ValueError, match="not members of the group"):
        await coordinator.share_group_history(
            _GROUP, WaShareGroupHistoryInput(to_jids=(_ALICE, _CAROL))
        )


async def test_stops_before_uploading_when_nothing_to_bundle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coordinator, dispatch, uploads = _coordinator(monkeypatch, records=[])

    with pytest.raises(ValueError, match="no messages to share"):
        await coordinator.share_group_history(
            _GROUP, WaShareGroupHistoryInput(to_jids=(_ALICE,))
        )

    assert dispatch.sent == []
    assert uploads == []


async def test_shares_bundle_and_notice_with_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coordinator, dispatch, uploads = _coordinator(monkeypatch)

    result = await coordinator.share_group_history(
        _GROUP,
        WaShareGroupHistoryInput(
            to_jids=(_ALICE,),
            messages=(
                {
                    "key": {"id": "M1", "remoteJid": _GROUP},
                    "message": {"conversation": "x"},
                },
            ),
        ),
    )

    assert result.bundle_message_id == "sent-1"
    assert result.notice_message_id == "sent-2"
    assert result.messages_count == 1
    assert result.history_receivers == (_ALICE,)
    assert result.non_history_receivers == (_BOB,)
    assert len(uploads) == 1
    assert uploads[0]["input"].crypto_type == "group-history"
    assert uploads[0]["input"].upload_path == "/mms/group-history"
    assert len(dispatch.sent) == 2
    bundle = dispatch.sent[0]["content"]["messageHistoryBundle"]
    assert bundle["directPath"] == "/mms/x"
    assert bundle["mediaKeyTimestamp"] == 1_700_000_000
    assert bundle["messageHistoryMetadata"] == {
        "historyReceivers": [_ALICE],
        "nonHistoryReceivers": [_BOB],
        "messageCount": 1,
        "oldestMessageTimestampInWindow": None,
        "oldestMessageTimestampInBundle": None,
    }
    notice = dispatch.sent[1]["content"]["messageHistoryNotice"]
    assert notice["messageHistoryMetadata"] == bundle["messageHistoryMetadata"]
