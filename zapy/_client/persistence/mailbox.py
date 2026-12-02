"""Inbound mailbox persistence (mirrors ``src/client/persistence/mailbox.ts``).

The proto encoding of ``event.message`` goes through the injected
``message_encoder`` seam: the message layer works with ``MessageDict`` values
and ``WAProto_pb2`` objects but exposes no shared dict-to-bytes helper, so
production wiring passes its own encoder (tests inject a JSON encoder).
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from typing import Any

from zapy._message.encode.content import MessageDict, needs_secret_persistence
from zapy._message.primitives.incoming import (
    WaIncomingMessageEvent,
    to_user_jid,
)
from zapy._protocol.defaults import HOST_DOMAIN, LID_SERVER
from zapy._store.contracts.contact import WaStoredContactRecord
from zapy._store.contracts.message import WaStoredMessageRecord
from zapy._store.contracts.message_secret import (
    WaMessageSecretEntry,
    WaMessageSecretStore,
)
from zapy._util.primitives import to_error

_logger = logging.getLogger("zapy._client.persistence.mailbox")


def _is_jid_type(jid: str, server: str) -> bool:
    at_index = len(jid) - len(server) - 1
    return at_index >= 1 and jid.endswith(f"@{server}") and jid[at_index] == "@"


def is_lid_jid(jid: str) -> bool:
    """Return whether ``jid`` lives on the LID server."""
    return _is_jid_type(jid, LID_SERVER)


def is_user_jid(jid: str) -> bool:
    """Return whether ``jid`` lives on the phone-number user server."""
    return _is_jid_type(jid, HOST_DOMAIN)


@dataclass(frozen=True, slots=True)
class WaPersistIncomingMailboxOptions:
    """Mailbox persist inputs (mirrors ``WaPersistIncomingMailboxOptions``)."""

    write_behind: Any
    message_secret_store: WaMessageSecretStore
    event: WaIncomingMessageEvent
    logger: Any = None
    persist_all_secrets: bool = False
    message_encoder: Callable[[MessageDict], bytes] | None = None


def _pair_lid_pn(first: str | None, second: str | None) -> tuple[str, str] | None:
    if not first or not second:
        return None
    if is_lid_jid(first) and is_user_jid(second):
        return (first, second)
    if is_lid_jid(second) and is_user_jid(first):
        return (second, first)
    return None


def _canonical_contact(
    primary: str, alt: str | None, now_ms: int
) -> WaStoredContactRecord:
    pair = _pair_lid_pn(primary, alt)
    if pair is not None:
        lid, phone_number = pair
        return WaStoredContactRecord(
            jid=lid,
            phone_number=phone_number,
            last_updated_ms=now_ms,
        )
    return WaStoredContactRecord(jid=primary, last_updated_ms=now_ms)


def _persist_contacts(
    write_behind: Any, event: WaIncomingMessageEvent, now_ms: int
) -> None:
    key = event.key
    if key is None:
        return
    raw_node = event.raw_node
    raw_participant = (
        raw_node.attrs.get("participant") if raw_node is not None else None
    )
    participant_jid = to_user_jid(raw_participant) if raw_participant else None
    sender_primary = key.participant or raw_participant or key.remote_jid
    if not sender_primary and not participant_jid:
        return

    written: set[str] = set()
    if sender_primary:
        alt = key.participant_alt
        if not alt and not key.is_group and sender_primary == key.remote_jid:
            alt = key.remote_jid_alt
        record = _canonical_contact(sender_primary, alt, now_ms)
        write_behind.persist_contact(record)
        written.add(record.jid)
        if record.phone_number:
            written.add(record.phone_number)
    if participant_jid and participant_jid not in written:
        write_behind.persist_contact(
            WaStoredContactRecord(jid=participant_jid, last_updated_ms=now_ms)
        )


def persist_incoming_mailbox_entities(
    options: WaPersistIncomingMailboxOptions,
) -> None:
    """Persist one inbound message, its contacts and (maybe) its secret."""
    import time

    logger = options.logger
    write_behind = options.write_behind
    event = options.event
    key = event.key
    stanza_id = key.id if key is not None else ""
    chat_jid = key.remote_jid if key is not None else ""
    if not stanza_id or not chat_jid:
        return

    now_ms = int(time.time() * 1000)
    try:
        message_bytes: bytes | None = None
        if event.message is not None and options.message_encoder is not None:
            message_bytes = options.message_encoder(event.message)
        raw_participant = (
            event.raw_node.attrs.get("participant")
            if event.raw_node is not None
            else None
        )
        write_behind.persist_message(
            WaStoredMessageRecord(
                id=stanza_id,
                thread_jid=chat_jid,
                sender_jid=(key.participant or raw_participant or key.remote_jid)
                if key is not None
                else None,
                participant_jid=raw_participant,
                from_me=key.from_me if key is not None else False,
                timestamp_ms=event.timestamp_seconds * 1000
                if event.timestamp_seconds is not None
                else None,
                message_bytes=message_bytes,
            )
        )
        _persist_contacts(write_behind, event, now_ms)
        raw_secret = (
            (event.message or {}).get("messageContextInfo", {}).get("messageSecret")
        )
        if (
            raw_secret
            and len(raw_secret) > 0
            and event.message is not None
            and (options.persist_all_secrets or needs_secret_persistence(event.message))
        ):
            raw_sender = (
                (key.participant or raw_participant or key.remote_jid)
                if key is not None
                else ""
            )
            sender_jid = to_user_jid(raw_sender) if raw_sender else ""

            async def _store_secret() -> None:
                try:
                    await options.message_secret_store.set(
                        stanza_id,
                        WaMessageSecretEntry(
                            secret=bytes(raw_secret), sender_jid=sender_jid
                        ),
                    )
                except Exception as error:
                    _log_warn(
                        logger,
                        "failed to persist message secret",
                        {"id": stanza_id, "message": str(to_error(error))},
                    )

            _spawn(_store_secret())
    except Exception as error:
        _log_warn(
            logger,
            "failed to persist incoming mailbox entities",
            {"id": stanza_id, "from": chat_jid, "message": str(to_error(error))},
        )


def _log_warn(logger: Any, message: str, context: dict[str, Any]) -> None:
    if logger is None:
        _logger.warning("%s %s", message, context)
        return
    warn = getattr(logger, "warn", None)
    if callable(warn):
        try:
            warn(message, context)
            return
        except TypeError:
            pass
    _logger.warning("%s %s", message, context)


def _spawn(awaitable: Coroutine[Any, Any, None]) -> None:
    import asyncio

    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        asyncio.run(awaitable)
        return
    task: asyncio.Task[None] = loop.create_task(awaitable)

    def _done(done_task: asyncio.Task[None]) -> None:
        if not done_task.cancelled():
            done_task.exception()

    task.add_done_callback(_done)


__all__: list[str] = [
    "WaPersistIncomingMailboxOptions",
    "is_lid_jid",
    "is_user_jid",
    "persist_incoming_mailbox_entities",
]
