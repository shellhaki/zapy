"""Facade tests for :mod:`zapy.client` (no network; fakes only).

Ports the ``spec/purpose.md`` target snippet plus the AGENTS.md section 6
rules: decorator + function handler registration, ``wait_for``, handler
isolation, phone-number normalization, and stable error codes.
"""

from __future__ import annotations

import asyncio
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from zapy import errors, events, jid
from zapy._client.types import WaIncomingMessageEvent, WaIncomingMessageKey
from zapy._client.types import WaIncomingReceiptEvent
from zapy._message.types import (
    WaMessageKey,
    WaSendAudioMessage,
    WaSendDocumentMessage,
    WaSendImageMessage,
    WaSendPollMessage,
    WaSendReactionMessage,
    WaSendTextMessage,
    WaSendVideoMessage,
)
from zapy._transport.types import BinaryNode
from zapy.client import Client, _as_bundle_store, _print_qr
from zapy.events import Message, QrUpdate
from zapy.stores.memory import MemoryStore


class FakeMessageCoordinator:
    """Duck-typed stand-in for the low-level message coordinator."""

    def __init__(self) -> None:
        """Record outbound sends and downloads."""
        self.sent: list[tuple[str, Any, Any]] = []
        self.download_source: Any = None

    async def send(self, to: str, content: Any, options: Any = None) -> Any:
        """Record ``(to, content, options)`` and resolve a fake publish id."""
        self.sent.append((to, content, options))
        return SimpleNamespace(id=f"ID-{len(self.sent)}")

    async def download(self, source: Any, options: Any = None) -> bytes:
        """Record ``source`` and resolve canned media bytes."""
        self.download_source = source
        return b"media-bytes"


class FakeGroupCoordinator:
    """Duck-typed stand-in for the low-level group coordinator."""

    def __init__(self) -> None:
        """Record group calls."""
        self.created: list[tuple[str, list[str], Any]] = []
        self.added: list[tuple[str, list[str]]] = []
        self.removed: list[tuple[str, list[str]]] = []

    async def create_group(
        self, subject: str, participants: list[str], options: Any = None
    ) -> Any:
        """Record the create call and resolve canned metadata."""
        self.created.append((subject, participants, options))
        return {"subject": subject, "participants": participants}

    async def add_participants(
        self, group_jid: str, participants: list[str]
    ) -> list[Any]:
        """Record an add call with per-JID results."""
        self.added.append((group_jid, participants))
        return [{"jid": item, "status": "ok"} for item in participants]

    async def remove_participants(
        self, group_jid: str, participants: list[str]
    ) -> list[Any]:
        """Record a remove call with per-JID results."""
        self.removed.append((group_jid, participants))
        return [{"jid": item, "status": "ok"} for item in participants]


class FakeAuthClient:
    """Records ``request_pairing_code`` calls and returns a canned code."""

    def __init__(self) -> None:
        """Build the call log."""
        self.requested: list[str] = []

    async def request_pairing_code(self, phone_number: str) -> str:
        """Record the number and resolve a canned 8-character code."""
        self.requested.append(phone_number)
        return "ABCD-1234"


class FakeWaClient:
    """Duck-typed stand-in for ``WaClient`` (emitter + coordinators)."""

    def __init__(self) -> None:
        """Build the fake coordinators and listener table."""
        self.listeners: dict[str, list[Any]] = {}
        self.message = FakeMessageCoordinator()
        self.group = FakeGroupCoordinator()
        self.auth = FakeAuthClient()
        self.connected = False

    def on(self, event: str, listener: Any) -> FakeWaClient:
        """Subscribe ``listener`` to ``event``."""
        self.listeners.setdefault(event, []).append(listener)
        return self

    def emit(self, event: str, payload: Any) -> None:
        """Synchronously dispatch ``payload`` like the real emitter."""
        for listener in list(self.listeners.get(event, ())):
            listener(payload)

    async def connect(self) -> None:
        """Mark the fake connected."""
        self.connected = True

    async def disconnect(self) -> None:
        """Mark the fake disconnected."""
        self.connected = False


def _node() -> BinaryNode:
    """Build a minimal stanza node for incoming-event fixtures."""
    return BinaryNode(tag="message", attrs={}, content=None)


def _incoming(
    text: str,
    *,
    chat: str = "2348012345678@s.whatsapp.net",
    sender: str | None = None,
    message_id: str = "MSG-1",
) -> WaIncomingMessageEvent:
    """Build a text ``WaIncomingMessageEvent`` fixture."""
    return WaIncomingMessageEvent(
        key=WaIncomingMessageKey(
            remote_jid=chat,
            id=message_id,
            from_me=False,
            participant=sender,
            is_group=sender is not None,
        ),
        raw_node=_node(),
        message={"conversation": text},
        timestamp_seconds=1700000000,
        push_name="Ada",
        stanza_id=message_id,
    )


def _client(session: str = "test") -> tuple[Client, FakeWaClient]:
    """Build a facade ``Client`` wired to a ``FakeWaClient``."""
    fake = FakeWaClient()
    return Client(session=session, store=object(), wa_client=fake), fake


async def _flush() -> None:
    """Let scheduled async handler tasks run to completion."""
    for _ in range(10):
        await asyncio.sleep(0)


async def test_purpose_snippet_shape() -> None:
    """The purpose.md snippet works: ping in, pong out (fakes, no network)."""
    client, fake = _client()

    @client.on("message")
    async def on_message(msg: Message) -> None:
        if msg.text == "ping":
            await msg.reply("pong")

    await client.start()
    fake.emit("message", _incoming("ping"))
    await _flush()
    await client.stop()

    assert len(fake.message.sent) == 1
    to, content, options = fake.message.sent[0]
    assert to == "2348012345678@s.whatsapp.net"
    assert isinstance(content, WaSendTextMessage)
    assert content.text == "pong"
    assert options is not None and options.quote is not None


async def test_on_function_form_and_unknown_event() -> None:
    """Direct ``on(name, handler)`` registers; unknown names raise."""
    client, fake = _client()
    seen: list[Message] = []

    async def handler(msg: Message) -> None:
        seen.append(msg)

    assert client.on("message", handler) is handler
    with pytest.raises(ValueError, match="unknown event"):
        client.on("nope", handler)

    await client.start()
    fake.emit("message", _incoming("hi"))
    await _flush()
    await client.stop()

    assert [msg.text for msg in seen] == ["hi"]


async def test_wait_for_match_and_timeout() -> None:
    """``wait_for`` resolves matching payloads and times out otherwise."""
    client, fake = _client()
    await client.start()

    async def _emit_later() -> None:
        await asyncio.sleep(0.01)
        fake.emit("message", _incoming("noise", chat="111@s.whatsapp.net"))
        fake.emit("message", _incoming("wanted", chat="222@s.whatsapp.net"))

    task = asyncio.ensure_future(_emit_later())
    found = await client.wait_for(
        "message", check=lambda m: m.chat == "222@s.whatsapp.net", timeout=5.0
    )
    await task
    assert found.text == "wanted"

    with pytest.raises(errors.TimeoutError, match="timed out"):
        await client.wait_for("message", timeout=0.01)
    await client.stop()


async def test_handler_exception_does_not_kill_dispatch() -> None:
    """One failing handler is logged; other handlers still run."""
    client, fake = _client()
    seen: list[str | None] = []

    async def bad(msg: Message) -> None:
        raise RuntimeError("boom")

    def good(msg: Message) -> None:
        seen.append(msg.text)

    client.on("message", bad)
    client.on("message", good)
    await client.start()
    fake.emit("message", _incoming("ping"))
    await _flush()
    await client.stop()

    assert seen == ["ping"]


async def test_phone_number_normalization() -> None:
    """Bare phone numbers and group ids normalize on send."""
    client, fake = _client()
    await client.start()

    await client.send_text("2348012345678", "hi")
    await client.send_text("123-456", "group hi")
    await client.send_text("2348012345678@s.whatsapp.net", "jid hi")
    await client.stop()

    assert [to for to, _, _ in fake.message.sent] == [
        "2348012345678@s.whatsapp.net",
        "123-456@g.us",
        "2348012345678@s.whatsapp.net",
    ]


def test_jid_helpers() -> None:
    """Public JID helpers delegate to the protocol layer."""
    assert jid.normalize("2348012345678") == "2348012345678@s.whatsapp.net"
    assert jid.normalize("123-456") == "123-456@g.us"
    assert jid.normalize("a@s.whatsapp.net") == "a@s.whatsapp.net"
    assert jid.parse("2348012345678@s.whatsapp.net") == (
        "2348012345678",
        "s.whatsapp.net",
    )
    assert jid.is_group("123-456@g.us") is True
    assert jid.is_group("2348012345678@s.whatsapp.net") is False
    assert jid.is_user("2348012345678@s.whatsapp.net") is True
    assert jid.is_lid("1234@lid") is True
    assert jid.is_newsletter("123@newsletter") is True
    assert jid.is_broadcast("123@broadcast") is True
    assert (
        jid.to_user_jid("2348012345678:42@s.whatsapp.net")
        == "2348012345678@s.whatsapp.net"
    )
    with pytest.raises(ValueError, match="recipient"):
        jid.normalize("   ")


def test_error_codes() -> None:
    """Every public error has a stable code and readable message."""
    cases = [
        (errors.ZapyError, "zapy_error"),
        (errors.ConnectionError, "connection_error"),
        (errors.AuthError, "auth_error"),
        (errors.SendError, "send_error"),
        (errors.TimeoutError, "timeout"),
        (errors.NotLoggedIn, "not_logged_in"),
    ]
    for cls, code in cases:
        assert issubclass(cls, errors.ZapyError)
        assert issubclass(cls, Exception)
        assert cls.code == code
        assert str(cls("do the thing")) != ""
    assert issubclass(errors.TimeoutError, Exception)
    assert not issubclass(errors.TimeoutError, TimeoutError)


async def test_send_helpers_build_typed_content() -> None:
    """Media/reaction/poll helpers build the low-level content shapes."""
    client, fake = _client()
    await client.start()

    await client.send_image("2348012345678", b"img", caption="hi")
    await client.send_video("2348012345678", b"vid")
    await client.send_audio("2348012345678", b"aud", mimetype="audio/ogg")
    await client.send_document(
        "2348012345678", b"doc", filename="r.pdf", mimetype="application/pdf"
    )
    await client.send_reaction("2348012345678", "👍", "MSG-9")
    await client.send_poll("2348012345678", "lunch?", ["pizza", "sushi"])
    await client.stop()

    kinds = [type(content) for _, content, _ in fake.message.sent]
    assert kinds == [
        WaSendImageMessage,
        WaSendVideoMessage,
        WaSendAudioMessage,
        WaSendDocumentMessage,
        WaSendReactionMessage,
        WaSendPollMessage,
    ]
    image = fake.message.sent[0][1]
    assert isinstance(image, WaSendImageMessage)
    assert image.proto_fields == {"caption": "hi"}
    video = fake.message.sent[1][1]
    assert isinstance(video, WaSendVideoMessage)
    assert video.proto_fields is None
    doc = fake.message.sent[3][1]
    assert isinstance(doc, WaSendDocumentMessage)
    assert doc.proto_fields == {"fileName": "r.pdf"}
    reaction = fake.message.sent[4][1]
    assert isinstance(reaction, WaSendReactionMessage)
    assert reaction.emoji == "👍"
    assert isinstance(reaction.target, WaMessageKey)
    assert reaction.target.remote_jid == "2348012345678@s.whatsapp.net"
    assert reaction.target.id == "MSG-9"
    poll = fake.message.sent[5][1]
    assert isinstance(poll, WaSendPollMessage)
    assert poll.name == "lunch?"
    assert poll.options == ("pizza", "sushi")


async def test_group_helpers_normalize() -> None:
    """Group helpers normalize JIDs and return coordinator results."""
    client, fake = _client()
    await client.start()

    meta = await client.create_group("team", ["2348012345678"], description="agents")
    assert meta["subject"] == "team"
    assert fake.group.created[0][1] == ["2348012345678@s.whatsapp.net"]

    added = await client.group_participants_add("123-456", ["2348012345678"])
    assert fake.group.added[0] == ("123-456@g.us", ["2348012345678@s.whatsapp.net"])
    assert added[0]["status"] == "ok"

    removed = await client.group_participants_remove("123-456@g.us", ["23480"])
    assert fake.group.removed[0] == ("123-456@g.us", ["23480@s.whatsapp.net"])
    assert removed[0]["status"] == "ok"
    await client.stop()


async def test_send_before_start_raises() -> None:
    """Sends without an inner client raise ``ConnectionError``."""
    client = Client(session="never-started", store=object())
    with pytest.raises(errors.ConnectionError, match="not started"):
        await client.send_text("2348012345678", "hi")


def test_zero_config_defaults() -> None:
    """``Client()`` needs no arguments and is multi-session safe."""
    first = Client()
    second = Client(session="other")
    assert first.session == "default"
    assert second.session == "other"
    assert "default" in repr(first)
    with pytest.raises(ValueError, match="non-empty"):
        Client(session="   ")


async def test_qr_connection_paired_mapping() -> None:
    """QR/connection/paired/disconnected payloads map to facade events."""
    seen_qr: list[events.QrUpdate] = []
    seen_conn: list[events.ConnectionUpdate] = []
    seen_gone: list[events.Disconnected] = []
    seen_paired: list[events.Paired] = []
    seen_codes: list[events.PairingCode] = []
    client, fake = _client()
    client.on("qr", seen_qr.append)
    client.on("connection", seen_conn.append)
    client.on("disconnected", seen_gone.append)
    client.on("paired", seen_paired.append)
    client.on("pairing_code", seen_codes.append)
    await client.start()

    fake.emit("auth_qr", {"qr": "2,abc", "ttl_ms": 20000.0})
    fake.emit("connection", {"status": "open", "reason": "connected"})
    fake.emit("connection", {"status": "close", "reason": "closed"})
    fake.emit("auth_paired", {"credentials": {"me_jid": "1@s.whatsapp.net"}})
    fake.emit("auth_pairing_code", {"code": "123-456"})
    await _flush()
    await client.stop()

    assert [update.qr for update in seen_qr] == ["2,abc"]
    assert [update.status for update in seen_conn] == ["open", "close"]
    assert [event.reason for event in seen_gone] == ["closed"]
    assert seen_paired[0].credentials == {"me_jid": "1@s.whatsapp.net"}
    assert [code.code for code in seen_codes] == ["123-456"]


async def test_receipt_and_message_fields() -> None:
    """Receipts map ids/status; group messages expose sender/chat flags."""
    client, fake = _client()
    seen_receipts: list[events.Receipt] = []
    seen_messages: list[Message] = []
    client.on("receipt", seen_receipts.append)
    client.on("message", seen_messages.append)
    await client.start()

    fake.emit(
        "receipt",
        WaIncomingReceiptEvent(
            raw_node=_node(),
            chat_jid="2348012345678@s.whatsapp.net",
            status="read",
            participant_jid=None,
            message_ids=("A1", "A2"),
        ),
    )
    fake.emit(
        "message",
        _incoming(
            "hey",
            chat="123-456@g.us",
            sender="2348012345678@s.whatsapp.net",
            message_id="G-1",
        ),
    )
    await _flush()
    await client.stop()

    assert [receipt.ids for receipt in seen_receipts] == [("A1", "A2")]
    assert seen_receipts[0].status == "read"
    assert seen_receipts[0].chat == "2348012345678@s.whatsapp.net"
    (group_msg,) = seen_messages
    assert group_msg.is_group is True
    assert group_msg.chat == "123-456@g.us"
    assert group_msg.sender == "2348012345678@s.whatsapp.net"
    assert group_msg.id == "G-1"
    assert group_msg.from_me is False
    assert group_msg.text == "hey"


async def test_download_media() -> None:
    """Media downloads delegate to the coordinator with the raw source."""
    client, fake = _client()
    await client.start()
    incoming = WaIncomingMessageEvent(
        key=WaIncomingMessageKey(
            remote_jid="2348012345678@s.whatsapp.net", id="M-1", from_me=False
        ),
        raw_node=_node(),
        message={"imageMessage": {"caption": "hi"}},
    )
    msg = events.message_from_incoming(incoming, client=client)
    assert msg.media == {"caption": "hi"}
    assert msg.text == "hi"

    assert await msg.download() == b"media-bytes"
    assert fake.message.download_source is incoming
    assert await client.download_media(msg) == b"media-bytes"

    bare = events.Message(text="hi", chat="c", sender="s", id="x", _client=client)
    with pytest.raises(errors.ZapyError, match="no media"):
        await client.download_media(bare)
    await client.stop()


async def test_unattached_message_helpers_raise() -> None:
    """Reply/react/download without a client raise a helpful error."""
    msg = events.Message(text="hi", chat="c", sender="s", id="x")
    with pytest.raises(errors.ZapyError, match="not attached"):
        await msg.reply("yo")
    with pytest.raises(errors.ZapyError, match="not attached"):
        await msg.react("👍")
    with pytest.raises(errors.ZapyError, match="not attached"):
        await msg.download()


async def test_async_context_manager() -> None:
    """``async with`` starts on entry and stops on exit."""
    fake = FakeWaClient()
    async with Client(session="ctx", store=object(), wa_client=fake) as client:
        assert fake.connected is True
        assert client.session == "ctx"
    assert fake.connected is False


async def test_start_is_idempotent() -> None:
    """Double ``start`` connects once; ``stop`` without start is a no-op."""
    client, fake = _client()
    await client.start()
    await client.start()
    assert fake.connected is True
    await client.stop()
    await client.stop()
    assert fake.connected is False


async def test_extract_text_and_media_shapes() -> None:
    """Text/media extraction covers wrappers, captions, and unknowns."""
    assert events.extract_text({"conversation": "a"}) == "a"
    assert events.extract_text({"extendedTextMessage": {"text": "b"}}) == "b"
    assert events.extract_text({"imageMessage": {"caption": "c"}}) == "c"
    assert (
        events.extract_text({"ephemeralMessage": {"message": {"conversation": "d"}}})
        == "d"
    )
    assert events.extract_text({"reactionMessage": {}}) is None
    assert events.extract_text(None) is None
    assert events.extract_text(42) is None
    assert events.extract_media({"videoMessage": {"a": 1}}) == {"a": 1}
    assert events.extract_media({"conversation": "x"}) is None
    assert events.extract_media(None) is None


async def test_request_pairing_code_normalizes_and_delegates() -> None:
    """Pairing codes strip to digits and reach the inner auth client."""
    client, fake = _client()
    assert await client.request_pairing_code("+1 (555) 123-4567") == "ABCD-1234"
    assert fake.auth.requested == ["15551234567"]


async def test_request_pairing_code_rejects_empty() -> None:
    """Pairing codes need at least one digit in the phone number."""
    client, _fake = _client()
    with pytest.raises(ValueError, match="must contain digits"):
        await client.request_pairing_code("  +--  ")


async def test_public_store_adapts_to_session_bundle() -> None:
    """``Client(store=MemoryStore())`` yields a callable ``session(id)``.

    Regression: the inner client calls ``store.session(session_id)``,
    but public stores expose ``.session`` as a domain instance, so the
    facade must adapt them through ``create_store`` first.
    """
    bundle = _as_bundle_store(MemoryStore())
    assert callable(bundle.session)
    session = bundle.session("s1")
    await session.auth.save(SimpleNamespace(me_jid="me@s.whatsapp.net"))
    loaded = await session.auth.load()
    assert loaded.me_jid == "me@s.whatsapp.net"


async def test_bundle_store_passes_through_untouched() -> None:
    """Objects with a callable ``session`` are used as-is (embedding)."""
    bundle = SimpleNamespace(session=lambda session_id: ("ok", session_id))
    assert _as_bundle_store(bundle) is bundle


def test_print_qr_renders_scannable_blocks(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The default QR hook renders terminal blocks, not the raw blob."""
    _print_qr(QrUpdate(qr="2@abc,def,ghi"))
    out = capsys.readouterr().out
    assert "Scan this QR code" in out
    assert "█" in out and "2@abc" not in out


def test_print_qr_falls_back_without_segno(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without ``segno`` the raw code prints with an install hint."""
    monkeypatch.setitem(sys.modules, "segno", None)
    _print_qr(QrUpdate(qr="2@abc,def"))
    out = capsys.readouterr().out
    assert "2@abc,def" in out and "shellzapy[qr]" in out
