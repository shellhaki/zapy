"""Port of ``src/retry/__tests__/tracker.test.ts``."""

from __future__ import annotations

from typing import Any

from zapy._infra.log import create_noop_logger
from zapy._retry.tracker import OutboundRetryTrackHint, create_outbound_retry_tracker
from zapy._retry.types import WaRetryPlaintextReplayPayload


class _Dict:
    """Attribute-access dict for fake publish results."""

    def __init__(self, **kwargs: Any) -> None:
        self.__dict__.update(kwargs)


class _FakeRetryStore:
    def __init__(
        self,
        *,
        ttl_ms: int = 60_000,
        raw: bool = False,
        on_upsert: Any = None,
    ) -> None:
        self._ttl_ms = ttl_ms
        self._raw = raw
        self._on_upsert = on_upsert

    async def get_ttl_ms(self) -> int:
        return self._ttl_ms

    async def supports_raw_replay_payload(self) -> bool:
        return self._raw

    async def upsert_outbound_message(self, record: Any) -> None:
        if self._on_upsert is not None:
            self._on_upsert(record)

    async def destroy(self) -> None:
        pass


def _plaintext(
    to: str, text: bytes = bytes([1, 2, 3])
) -> WaRetryPlaintextReplayPayload:
    return WaRetryPlaintextReplayPayload(
        mode="plaintext", to=to, type="text", plaintext=text
    )


async def _publish(result_id: str) -> Any:
    return _Dict(id=result_id, attempts=1, ack_node=None, ack=None)


async def test_tracker_persists_once_when_hint_matches_publish_result() -> None:
    upserts: list[dict[str, Any]] = []
    store = _FakeRetryStore(
        on_upsert=lambda record: upserts.append(
            {
                "messageId": record["messageId"],
                "toJid": record["toJid"],
                "replayPayload": record["replayPayload"],
            }
        )
    )
    tracker = create_outbound_retry_tracker(
        retry_store=store,  # type: ignore[arg-type]
        logger=create_noop_logger(),
    )
    result = await tracker.track(
        OutboundRetryTrackHint(
            message_id_hint="hinted-id",
            to_jid="551100000000@s.whatsapp.net",
            replay_payload=_plaintext("551100000000@s.whatsapp.net"),
        ),
        lambda: _publish("hinted-id"),
    )
    assert result.id == "hinted-id"
    assert len(upserts) == 1
    assert upserts[0]["messageId"] == "hinted-id"
    assert isinstance(upserts[0]["replayPayload"], bytes)


async def test_tracker_skips_codec_when_store_supports_raw_payloads() -> None:
    persisted: dict[str, Any] = {}
    store = _FakeRetryStore(raw=True, on_upsert=lambda record: persisted.update(record))
    tracker = create_outbound_retry_tracker(
        retry_store=store,  # type: ignore[arg-type]
        logger=create_noop_logger(),
    )
    payload = _plaintext("551100000000@s.whatsapp.net", bytes([6, 7, 8]))
    await tracker.track(
        OutboundRetryTrackHint(to_jid=payload.to, replay_payload=payload),
        lambda: _publish("raw-id"),
    )
    assert not isinstance(persisted["replayPayload"], bytes)
    assert persisted["replayPayload"] == payload


async def test_tracker_persists_publish_result_without_id_hint() -> None:
    upserts: list[dict[str, Any]] = []
    store = _FakeRetryStore(
        on_upsert=lambda record: upserts.append(
            {"messageId": record["messageId"], "toJid": record["toJid"]}
        )
    )
    tracker = create_outbound_retry_tracker(
        retry_store=store,  # type: ignore[arg-type]
        logger=create_noop_logger(),
    )
    await tracker.track(
        OutboundRetryTrackHint(
            to_jid="551100000000@s.whatsapp.net",
            replay_payload=_plaintext("551100000000@s.whatsapp.net", bytes([9])),
        ),
        lambda: _publish("published-id"),
    )
    assert len(upserts) == 1
    assert upserts[0]["messageId"] == "published-id"
    assert upserts[0]["toJid"] == "551100000000@s.whatsapp.net"


async def test_tracker_persists_only_server_rewritten_id() -> None:
    upserts: list[str] = []
    store = _FakeRetryStore(
        on_upsert=lambda record: upserts.append(record["messageId"])
    )
    tracker = create_outbound_retry_tracker(
        retry_store=store,  # type: ignore[arg-type]
        logger=create_noop_logger(),
    )
    await tracker.track(
        OutboundRetryTrackHint(
            message_id_hint="hinted-id",
            to_jid="551100000000@s.whatsapp.net",
            replay_payload=_plaintext("551100000000@s.whatsapp.net", bytes([7])),
        ),
        lambda: _publish("server-id"),
    )
    assert upserts == ["server-id"]


async def test_tracker_skips_eligible_requester_default_for_groups() -> None:
    persisted: dict[str, Any] = {}
    store = _FakeRetryStore(on_upsert=lambda record: persisted.update(record))
    tracker = create_outbound_retry_tracker(
        retry_store=store,  # type: ignore[arg-type]
        logger=create_noop_logger(),
    )
    await tracker.track(
        OutboundRetryTrackHint(
            to_jid="123456@g.us",
            replay_payload=_plaintext("123456@g.us", bytes([1])),
        ),
        lambda: _publish("group-id"),
    )
    assert persisted.get("eligibleRequesterDeviceJids") is None
