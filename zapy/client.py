"""The friendly ``zapy`` facade: :class:`Client`.

Zero-config asyncio API for AI agents. Thin wrappers only: every send
delegates to the low-level coordinators on the inner ``WaClient``
(:attr:`message`, :attr:`group`), and every event is mapped from the
coordinator payloads in :mod:`zapy.events`. Protocol behavior is never
reimplemented here.

Example:
    ```python
    from zapy import Client

    client = Client()  # session "default", SQLite at ./.zapy/default.sqlite

    @client.on("message")
    async def on_message(msg):
        if msg.text == "ping":
            await msg.reply("pong")

    client.run()  # connects, pairs on first run, handles Ctrl+C
    ```
"""

from __future__ import annotations

import asyncio
import importlib
import inspect
import logging
import os
from collections.abc import Callable, Mapping, Sequence
from typing import Any, overload

from zapy import errors as _errors
from zapy import events as _events
from zapy import jid as _jid
from zapy._client.client import WaClient
from zapy._client.types import WaClientOptions, WaSendMessageOptions
from zapy._message.types import (
    MediaInput,
    WaMessageKey,
    WaSendAudioMessage,
    WaSendDocumentMessage,
    WaSendImageMessage,
    WaSendPollMessage,
    WaSendReactionMessage,
    WaSendVideoMessage,
)
from zapy._store.create_store import WaStore

__all__ = ["Client", "EventHandler", "EventCheck"]

_logger = logging.getLogger(__name__)

#: Sync or async event callback (receives one public payload, returns anything).
EventHandler = Callable[..., Any]
#: Predicate for :meth:`Client.wait_for` (returns True for the wanted payload).
EventCheck = Callable[[Any], bool]

_FACADE_EVENT_NAMES: tuple[str, ...] = (
    "message",
    "receipt",
    "connection",
    "qr",
    "pairing_code",
    "paired",
    "disconnected",
    "group",
    "presence",
    "chatstate",
    "call",
)

_WA_TO_FACADE: dict[str, tuple[str, ...]] = {
    "message": ("message",),
    "receipt": ("receipt",),
    "connection": ("connection", "disconnected"),
    "auth_qr": ("qr",),
    "auth_pairing_code": ("pairing_code",),
    "auth_paired": ("paired",),
    "group": ("group",),
    "presence": ("presence",),
    "chatstate": ("chatstate",),
    "call": ("call",),
}

_FACADE_TO_WA: dict[str, tuple[str, ...]] = {
    "message": ("message",),
    "receipt": ("receipt",),
    "connection": ("connection",),
    "qr": ("auth_qr",),
    "pairing_code": ("auth_pairing_code",),
    "paired": ("auth_paired",),
    "disconnected": ("connection",),
    "group": ("group",),
    "presence": ("presence",),
    "chatstate": ("chatstate",),
    "call": ("call",),
}


def _default_store_path(session: str) -> str:
    """Default SQLite path for ``session`` (``./.zapy/<session>.sqlite``)."""
    return os.path.join(".zapy", f"{session}.sqlite")


def _resolve_default_store(session: str, store_path: str | None) -> Any:
    """Build the zero-config store: sibling ``SqliteStore`` or memory.

    The sibling ``zapy.stores`` package owns ``SqliteStore``; until it
    lands, fall back to an in-memory :class:`WaStore` so ``Client()``
    keeps working.
    """
    path = store_path or _default_store_path(session)
    try:
        stores = importlib.import_module("zapy.stores")
    except ImportError:
        _logger.debug("zapy.stores not landed yet; using in-memory store")
        return WaStore()
    factory = getattr(stores, "SqliteStore", None)
    if factory is None:
        raise ImportError(
            "zapy.stores is present but has no SqliteStore; "
            "pass store= explicitly (see zapy.stores)"
        )
    return factory(path)


def _print_qr(update: _events.QrUpdate) -> None:
    """Default QR hook: render a scannable terminal QR with instructions.

    Uses ``segno`` when installed (``uv pip install "shellzapy[qr]"``);
    otherwise prints the raw code with the same hint.
    """
    print("Scan this QR code with WhatsApp (Linked devices):")
    try:
        import segno
    except ImportError:
        print(update.qr)
        print('Tip: "uv pip install shellzapy[qr]" renders a scannable QR.')
        return
    segno.make(update.qr or "").terminal(compact=True, border=1)


class Client:
    """Friendly WhatsApp client; one instance per session.

    Zero-config: ``Client()`` uses session ``"default"`` with a SQLite
    store at ``./.zapy/default.sqlite`` (in-memory until the sibling
    ``zapy.stores`` package lands) and prints the pairing QR in the
    terminal. Multiple instances work in one process (no globals).

    Example:
        ```python
        from zapy import Client

        client = Client()

        @client.on("message")
        async def on_message(msg):
            if msg.text == "ping":
                await msg.reply("pong")

        client.run()
        ```
    """

    def __init__(
        self,
        session: str = "default",
        store: Any | None = None,
        *,
        store_path: str | None = None,
        on_qr: Callable[[_events.QrUpdate], Any] | None = None,
        wa_client: Any | None = None,
    ) -> None:
        """Create a client without connecting (call :meth:`start`/:meth:`run`).

        ``session`` names the session (isolated credentials per name).
        ``store`` is one store object backing all domains (sibling
        ``zapy.stores`` names like ``SqliteStore``/``MemoryStore``, or a
        :class:`WaStore`); ``store_path`` overrides only the default
        SQLite path. ``on_qr`` replaces the default terminal QR print.
        ``wa_client`` injects a ready inner client (tests/embedding).
        """
        sid = session.strip()
        if not sid:
            raise ValueError("session must be a non-empty string")
        self._session: str = sid
        self._store: Any | None = store
        self._store_path: str | None = store_path
        self._inner: Any | None = wa_client
        self._handlers: dict[str, list[EventHandler]] = {}
        self._wa_subscribed: set[str] = set()
        self._started: bool = False
        self._stop_event: asyncio.Event | None = None
        if on_qr is not None:
            self._add_handler("qr", on_qr)

    def __repr__(self) -> str:
        """Unambiguous instance description (session + started flag)."""
        return f"Client(session={self._session!r}, started={self._started})"

    @property
    def session(self) -> str:
        """This client's session name.

        Example:
            ```python
            Client(session="agent-1").session  # "agent-1"
            ```
        """
        return self._session

    @property
    def message(self) -> Any:
        """Low-level message coordinator (advanced use; needs :meth:`start`).

        Example:
            ```python
            await client.start()
            await client.message.send(to, content)
            ```
        """
        return self._require_inner().message

    @property
    def group(self) -> Any:
        """Low-level group coordinator (advanced use; needs :meth:`start`).

        Example:
            ```python
            await client.start()
            await client.group.query_group_metadata(group_jid)
            ```
        """
        return self._require_inner().group

    # -- events --------------------------------------------------------

    @overload
    def on(self, event: str) -> Callable[[EventHandler], EventHandler]: ...
    @overload
    def on(self, event: str, handler: EventHandler) -> EventHandler: ...
    def on(self, event: str, handler: EventHandler | None = None) -> Any:
        """Subscribe to an event; also usable as a decorator.

        Handlers may be sync or async; an exception in one handler is
        logged and never kills the client or other handlers.

        Example:
            ```python
            @client.on("message")
            async def on_message(msg):
                print(msg.text)

            client.on("receipt", on_receipt)
            ```
        """
        if handler is None:

            def decorator(fn: EventHandler) -> EventHandler:
                self._add_handler(event, fn)
                return fn

            return decorator
        self._add_handler(event, handler)
        return handler

    async def wait_for(
        self,
        event: str,
        check: EventCheck | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        """Wait for the next ``event`` payload matching ``check``.

        Raises :class:`zapy.errors.TimeoutError` on ``timeout``.

        Example:
            ```python
            reply = await client.wait_for(
                "message", check=lambda m: m.chat == chat, timeout=30.0
            )
            ```
        """
        self._validate_event(event)
        loop = asyncio.get_running_loop()
        future: asyncio.Future[Any] = loop.create_future()

        def _handler(payload: Any) -> None:
            try:
                matched = check(payload) if check is not None else True
            except Exception as exc:
                _logger.warning("wait_for check raised; ignoring payload: %r", exc)
                return
            if matched and not future.done():
                future.set_result(payload)

        self._add_handler(event, _handler)
        try:
            return await asyncio.wait_for(future, timeout)
        except asyncio.TimeoutError as exc:
            raise _errors.TimeoutError(
                f"timed out waiting for event {event!r}"
                + (f" after {timeout}s" if timeout is not None else "")
                + "; call wait_for again to keep waiting"
            ) from exc
        finally:
            self._remove_handler(event, _handler)

    # -- lifecycle -----------------------------------------------------

    async def start(self) -> None:
        """Connect (pairing via QR on first run); no-op when started.

        Example:
            ```python
            await client.start()
            ```
        """
        if self._started:
            return
        if self._inner is None:
            self._inner = self._build_inner()
        if not self._handlers.get("qr"):
            self._add_handler("qr", _print_qr)
        self._attach_all()
        await self._inner.connect()
        self._started = True

    async def stop(self) -> None:
        """Disconnect gracefully; no-op when not started.

        Example:
            ```python
            await client.stop()
            ```
        """
        try:
            if self._inner is not None and self._started:
                await self._inner.disconnect()
        finally:
            self._started = False
            if self._stop_event is not None:
                self._stop_event.set()

    async def request_pairing_code(self, phone_number: str) -> str:
        """Request an 8-character link code for ``phone_number``.

        Enter the code on the phone (WhatsApp Settings → Linked devices
        → Link a device) to pair without scanning a QR. The client must
        be started; wait for the ``"paired"`` event afterwards.

        Example:
            ```python
            await client.start()
            code = await client.request_pairing_code("+15551234567")
            print("enter on your phone:", code)
            await client.wait_for("paired", timeout=120.0)
            ```
        """
        digits = "".join(ch for ch in phone_number.strip() if "0" <= ch <= "9")
        if not digits:
            raise ValueError("phone_number must contain digits")
        code: str = await self._require_inner().auth.request_pairing_code(digits)
        return code

    def run(self) -> None:
        """Connect and block until Ctrl+C (reconnects handled internally).

        Example:
            ```python
            client.run()
            ```
        """
        try:
            asyncio.run(self._run_forever())
        except KeyboardInterrupt:
            pass

    async def _run_forever(self) -> None:
        """Start, then wait until stopped or the loop is cancelled."""
        await self.start()
        self._stop_event = asyncio.Event()
        try:
            await self._stop_event.wait()
        finally:
            self._stop_event = None
            await self.stop()

    async def __aenter__(self) -> Client:
        """Enter an async context (starts the client).

        Example:
            ```python
            async with Client() as client:
                await client.send_text("2348012345678", "hi")
            ```
        """
        await self.start()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        """Leave an async context (stops the client)."""
        await self.stop()

    # -- sending -------------------------------------------------------

    async def send_text(self, to: str, text: str, *, quote: Any | None = None) -> str:
        """Send a text message; resolves with the message id.

        ``to`` is a JID or bare phone number; ``quote`` quotes another
        message (see :meth:`zapy.events.Message.reply`).

        Example:
            ```python
            await client.send_text("2348012345678", "hello")
            ```
        """
        from zapy._message.types import WaSendTextMessage

        options = WaSendMessageOptions(quote=quote) if quote is not None else None
        return await self._send(to, WaSendTextMessage(text=text), options)

    async def send_image(
        self,
        to: str,
        image: MediaInput,
        *,
        caption: str | None = None,
        mimetype: str | None = None,
    ) -> str:
        """Send an image (path, bytes, or file-like); resolves with the id.

        Example:
            ```python
            await client.send_image(chat, "photo.jpg", caption="hi")
            ```
        """
        return await self._send(
            to,
            WaSendImageMessage(
                media=image,
                mimetype=mimetype,
                proto_fields={"caption": caption} if caption is not None else None,
            ),
        )

    async def send_video(
        self,
        to: str,
        video: MediaInput,
        *,
        caption: str | None = None,
        mimetype: str | None = None,
    ) -> str:
        """Send a video (path, bytes, or file-like); resolves with the id.

        Example:
            ```python
            await client.send_video(chat, "clip.mp4", caption="hi")
            ```
        """
        return await self._send(
            to,
            WaSendVideoMessage(
                media=video,
                mimetype=mimetype,
                proto_fields={"caption": caption} if caption is not None else None,
            ),
        )

    async def send_audio(
        self,
        to: str,
        audio: MediaInput,
        *,
        mimetype: str | None = None,
    ) -> str:
        """Send audio/a voice note (path, bytes, or file-like).

        Example:
            ```python
            await client.send_audio(chat, "note.ogg")
            ```
        """
        return await self._send(to, WaSendAudioMessage(media=audio, mimetype=mimetype))

    async def send_document(
        self,
        to: str,
        document: MediaInput,
        *,
        filename: str | None = None,
        caption: str | None = None,
        mimetype: str | None = None,
    ) -> str:
        """Send a document (path, bytes, or file-like); resolves with the id.

        Example:
            ```python
            await client.send_document(chat, "report.pdf", filename="report.pdf")
            ```
        """
        fields: dict[str, Any] = {}
        if filename is not None:
            fields["fileName"] = filename
        if caption is not None:
            fields["caption"] = caption
        return await self._send(
            to,
            WaSendDocumentMessage(
                media=document,
                mimetype=mimetype,
                proto_fields=fields or None,
            ),
        )

    async def send_reaction(
        self, chat: str, emoji: str, message_id: str, *, from_me: bool = False
    ) -> str:
        """React to a message (``""`` removes); resolves with the new id.

        Example:
            ```python
            await client.send_reaction(chat, "👍", message_id)
            ```
        """
        return await self._send(
            chat,
            WaSendReactionMessage(
                emoji=emoji,
                target=WaMessageKey(
                    remote_jid=_jid.normalize(chat),
                    id=message_id,
                    from_me=from_me,
                ),
            ),
        )

    async def send_poll(
        self,
        to: str,
        question: str,
        options: Sequence[str],
        *,
        selectable_count: int | None = None,
    ) -> str:
        """Send a poll; resolves with the message id.

        Example:
            ```python
            await client.send_poll(chat, "lunch?", ["pizza", "sushi"])
            ```
        """
        return await self._send(
            to,
            WaSendPollMessage(
                name=question,
                options=tuple(options),
                selectable_count=selectable_count,
            ),
        )

    async def download_media(self, message: _events.Message) -> bytes:
        """Download and decrypt a message's media.

        Example:
            ```python
            data = await client.download_media(msg)
            ```
        """
        if message.media is None and message._incoming is None and message.raw is None:
            raise _errors.ZapyError(
                "message has no media to download (msg.media is None)"
            )
        inner = self._require_inner()
        source = message._incoming if message._incoming is not None else message.raw
        data = await inner.message.download(source)
        return bytes(data)

    # -- groups ----------------------------------------------------------

    async def create_group(
        self,
        subject: str,
        participants: Sequence[str],
        *,
        description: str | None = None,
    ) -> Any:
        """Create a group; phone numbers are normalized automatically.

        Resolves with the group metadata.

        Example:
            ```python
            meta = await client.create_group("team", ["2348012345678"])
            ```
        """
        from zapy._client.coordinators.group import WaGroupCreateOptions

        inner = self._require_inner()
        jids = [_jid.normalize(participant) for participant in participants]
        options = (
            WaGroupCreateOptions(description=description)
            if description is not None
            else None
        )
        try:
            return await inner.group.create_group(subject, jids, options)
        except _errors.ZapyError:
            raise
        except Exception as exc:
            raise _errors.SendError(
                f"failed to create group {subject!r}: {exc}; "
                "verify the participants and retry"
            ) from exc

    async def group_participants_add(
        self, group: str, participants: Sequence[str]
    ) -> list[Any]:
        """Add participants (JIDs or phone numbers); per-JID results.

        Example:
            ```python
            await client.group_participants_add(group_jid, ["2348012345678"])
            ```
        """
        return await self._change_participants("add", group, participants)

    async def group_participants_remove(
        self, group: str, participants: Sequence[str]
    ) -> list[Any]:
        """Remove participants (JIDs or phone numbers); per-JID results.

        Example:
            ```python
            await client.group_participants_remove(group_jid, [phone])
            ```
        """
        return await self._change_participants("remove", group, participants)

    # -- internals -------------------------------------------------------

    def _build_inner(self) -> Any:
        """Construct the real ``WaClient`` from session + store."""
        store = (
            self._store
            if self._store is not None
            else _resolve_default_store(self._session, self._store_path)
        )
        return WaClient(
            WaClientOptions(store=_as_bundle_store(store), session_id=self._session)
        )

    def _require_inner(self) -> Any:
        """Return the inner client or raise a not-started error."""
        if self._inner is None:
            raise _errors.ConnectionError(
                "client is not started; call await client.start() "
                "or use client.run() / async with first"
            )
        return self._inner

    async def _send(self, to: str, content: Any, options: Any = None) -> str:
        """Normalize ``to``, send ``content``, and return the message id."""
        jid = _jid.normalize(to)
        inner = self._require_inner()
        send_options = options if options is not None else WaSendMessageOptions()
        try:
            result = await inner.message.send(jid, content, send_options)
        except _errors.ZapyError:
            raise
        except Exception as exc:
            raise _errors.SendError(
                f"failed to send message to {jid}: {exc}; "
                "verify the recipient and retry"
            ) from exc
        message_id = getattr(result, "id", None)
        return str(message_id) if message_id else ""

    async def _change_participants(
        self, action: str, group: str, participants: Sequence[str]
    ) -> list[Any]:
        """Apply a group participant change with normalized JIDs."""
        inner = self._require_inner()
        group_jid = _jid.normalize(group)
        jids = [_jid.normalize(participant) for participant in participants]
        try:
            if action == "add":
                result = await inner.group.add_participants(group_jid, jids)
            else:
                result = await inner.group.remove_participants(group_jid, jids)
        except _errors.ZapyError:
            raise
        except Exception as exc:
            raise _errors.SendError(
                f"failed to {action} participants in {group_jid}: {exc}; "
                "verify the group and participants, then retry"
            ) from exc
        return list(result)

    def _validate_event(self, event: str) -> None:
        """Reject unknown facade event names with a helpful error."""
        if event not in _FACADE_EVENT_NAMES:
            raise ValueError(
                f"unknown event {event!r}; expected one of: "
                + ", ".join(_FACADE_EVENT_NAMES)
            )

    def _add_handler(self, event: str, handler: EventHandler) -> None:
        """Register ``handler`` and subscribe the underlying wa event(s)."""
        self._validate_event(event)
        self._handlers.setdefault(event, []).append(handler)
        if self._inner is not None:
            for wa_name in _FACADE_TO_WA[event]:
                self._ensure_wa_subscription(wa_name)

    def _remove_handler(self, event: str, handler: EventHandler) -> None:
        """Remove one ``handler`` registration (used by :meth:`wait_for`)."""
        handlers = self._handlers.get(event)
        if handlers:
            try:
                handlers.remove(handler)
            except ValueError:
                pass

    def _attach_all(self) -> None:
        """Subscribe every underlying wa event needed by current handlers."""
        for event in self._handlers:
            for wa_name in _FACADE_TO_WA[event]:
                self._ensure_wa_subscription(wa_name)

    def _ensure_wa_subscription(self, wa_name: str) -> None:
        """Subscribe to one underlying wa event, exactly once."""
        inner = self._inner
        if inner is None or wa_name in self._wa_subscribed:
            return

        def _dispatch(payload: Any, _wa: str = wa_name) -> None:
            self._on_wa_event(_wa, payload)

        inner.on(wa_name, _dispatch)
        self._wa_subscribed.add(wa_name)

    def _on_wa_event(self, wa_name: str, payload: Any) -> None:
        """Convert one wa payload and fan out to facade handlers."""
        for event in _WA_TO_FACADE.get(wa_name, ()):
            converted = self._convert(event, payload)
            if converted is None:
                continue
            for handler in list(self._handlers.get(event, ())):
                self._invoke_handler(handler, converted)

    def _convert(self, event: str, payload: Any) -> Any | None:
        """Map one wa payload to a facade payload (None = skip)."""
        if event == "message":
            return _events.message_from_incoming(payload, client=self)
        if event == "receipt":
            return _events.receipt_from_incoming(payload)
        if event == "connection":
            return _events.connection_from_payload(payload)
        if event == "disconnected":
            update = _events.connection_from_payload(payload)
            if update.status != "close":
                return None
            return _events.disconnected_from_payload(payload)
        if event == "qr":
            return _events.qr_from_payload(payload)
        if event == "pairing_code":
            return _events.pairing_code_from_payload(payload)
        if event == "paired":
            return _events.paired_from_payload(payload)
        if event == "group":
            return _events.GroupUpdate(
                action=str(self._payload_field(payload, "action", "") or ""),
                group_jid=self._payload_field(payload, "group_jid")
                or self._payload_field(payload, "chat_jid"),
                author_jid=self._payload_field(payload, "author_jid"),
                timestamp=self._payload_field(payload, "timestamp_seconds"),
                raw=payload,
            )
        if event == "presence":
            return _events.PresenceUpdate(
                chat=self._payload_field(payload, "chat_jid"),
                state=str(
                    self._payload_field(payload, "type", "")
                    or self._payload_field(payload, "state", "")
                    or ""
                ),
                raw=payload,
            )
        if event == "chatstate":
            return _events.ChatStateUpdate(
                chat=self._payload_field(payload, "chat_jid"),
                state=str(self._payload_field(payload, "state", "") or ""),
                raw=payload,
            )
        if event == "call":
            return _events.CallUpdate(
                call_id=self._payload_field(payload, "call_id"), raw=payload
            )
        return None

    @staticmethod
    def _payload_field(payload: Any, name: str, default: Any = None) -> Any:
        """Read ``name`` from an attribute object or a mapping."""
        if isinstance(payload, Mapping):
            return payload.get(name, default)
        return getattr(payload, name, default)

    def _invoke_handler(self, handler: EventHandler, payload: Any) -> None:
        """Call one handler; sync/async both, exceptions logged only."""
        try:
            result = handler(payload)
        except Exception as exc:
            _logger.exception("event handler %r failed; continuing", handler)
            _logger.debug("handler error detail: %r", exc)
            return
        if inspect.isawaitable(result):
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                _logger.error(
                    "async event handler %r has no running loop; dropping payload",
                    handler,
                )
                close = getattr(result, "close", None)
                if callable(close):
                    close()
                return
            task = loop.create_task(_await_handler(handler, result))
            task.add_done_callback(_log_task_outcome)


def _as_bundle_store(store: Any) -> Any:
    """Return a ``create_store()`` bundle for the inner client.

    The inner client needs ``store.session(session_id)``; public stores
    (``SqliteStore``/``MemoryStore``/``JsonFileStore``) expose per-domain
    attributes instead, so they are adapted through ``to_backend()``
    (one store backs one session). Objects that already quack like a
    bundle pass through untouched (tests, embedding).
    """
    if callable(getattr(store, "session", None)):
        return store
    from zapy._store.create_store import WaCreateStoreOptions, create_store
    from zapy.stores.base import CACHE_BACKEND_DOMAINS, STORE_BACKEND_DOMAINS

    to_backend = getattr(store, "to_backend", None)
    backend = to_backend() if callable(to_backend) else None
    if backend is None:
        from zapy.stores.base import to_wa_backend

        backend = to_wa_backend(store)
    return create_store(
        WaCreateStoreOptions(
            backends={"public": backend},
            providers={domain: "public" for domain in STORE_BACKEND_DOMAINS},
            cache_providers={domain: "public" for domain in CACHE_BACKEND_DOMAINS},
        )
    )


async def _await_handler(handler: EventHandler, awaitable: Any) -> None:
    """Await one async handler outcome, logging failures."""
    try:
        await awaitable
    except Exception as exc:
        _logger.exception("async event handler %r failed; continuing", handler)
        _logger.debug("handler error detail: %r", exc)


def _log_task_outcome(task: asyncio.Task[None]) -> None:
    """Consume handler-task results (outcomes are already logged)."""
    try:
        task.result()
    except Exception:  # pragma: no cover - _await_handler swallows first
        _logger.debug("handler task ended with an error", exc_info=True)
