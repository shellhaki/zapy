"""History-sync chunk processing (mirrors ``persistence/history-sync.ts``).

# DEVIATION: the oracle walks the inflated chunk with an incremental
proto-field streamer (constant memory); this port decodes the whole
``HistorySync`` with ``WAProto_pb2`` first and then applies the identical
filters, mappings and store writes.
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from zapy._client.persistence.history_blob import (
    WaHistoryBlobSource,
    WaHistoryBlobStream,
    flush_pending_writes,
    open_history_blob_stream,
)
from zapy._infra.log import Logger
from zapy._message.context_info import proto_message_to_dict
from zapy._message.encode.content import MessageDict
from zapy._message.primitives.incoming import (
    is_broadcast_jid,
    is_group_jid,
    resolve_web_message_info_author,
)
from zapy._protocol.defaults import HOST_DOMAIN
from zapy._proto import WAProto_pb2
from zapy._util.primitives import to_error

HISTORY_SYNC_FIELDS: dict[str, int] = {
    "CONVERSATIONS": 2,
    "CHUNK_ORDER": 5,
    "PROGRESS": 6,
    "PUSHNAMES": 7,
    "PHONE_NUMBER_TO_LID_MAPPINGS": 15,
    "NCT_SALT": 19,
    "INLINE_CONTACTS": 20,
}

CONVERSATION_FIELDS: dict[str, int] = {
    "ID": 1,
    "MESSAGES": 2,
}

_HISTORY_SYNC_TYPE_BY_NAME: dict[str, int] = {
    "INITIAL_BOOTSTRAP": 0,
    "INITIAL_STATUS_V3": 1,
    "FULL": 2,
    "RECENT": 3,
    "PUSH_NAME": 4,
    "NON_BLOCKING_DATA": 5,
    "ON_DEMAND": 6,
    "RECENT_CONVERSATIONS_ON_DEMAND": 9,
}

_HANDLED_SYNC_TYPES: frozenset[int] = frozenset(
    {
        _HISTORY_SYNC_TYPE_BY_NAME["INITIAL_BOOTSTRAP"],
        _HISTORY_SYNC_TYPE_BY_NAME["RECENT"],
        _HISTORY_SYNC_TYPE_BY_NAME["FULL"],
        _HISTORY_SYNC_TYPE_BY_NAME["PUSH_NAME"],
        _HISTORY_SYNC_TYPE_BY_NAME["ON_DEMAND"],
        _HISTORY_SYNC_TYPE_BY_NAME["NON_BLOCKING_DATA"],
    }
)

_STATUS_V3_TYPE: int = _HISTORY_SYNC_TYPE_BY_NAME["INITIAL_STATUS_V3"]

HISTORY_SYNC_MAX_PENDING_WRITES: int = 1024
HISTORY_SYNC_MAX_PARKED_MESSAGES: int = 1024


def _is_user_jid_like(jid: str) -> bool:
    at_index = len(jid) - len(HOST_DOMAIN) - 1
    return at_index >= 1 and jid.endswith(f"@{HOST_DOMAIN}") and jid[at_index] == "@"


@dataclass(frozen=True, slots=True)
class WaHistorySyncChunkRef:
    """Chunk identity (mirrors ``WaHistorySyncChunkRef``)."""

    id: str
    sync_type: int


@dataclass(frozen=True, slots=True)
class WaHistorySyncChunkEvent:
    """Chunk outcome event (mirrors ``WaHistorySyncChunkEvent``)."""

    id: str
    sync_type: int
    messages_count: int
    conversations_count: int
    pushnames_count: int
    inline_contacts_count: int
    chunk_order: int | None = None
    progress: int | None = None


@dataclass(frozen=True, slots=True)
class WaHistorySyncPrivacyTokenConversation:
    """Privacy-token conversation (mirrors the internal TS interface)."""

    jid: str
    tc_token: bytes | None = None
    tc_token_timestamp: int | None = None
    tc_token_sender_timestamp: int | None = None


@dataclass(frozen=True, slots=True)
class WaHistorySyncDeps:
    """History-sync dependencies (mirrors ``WaHistorySyncDeps``)."""

    logger: Logger
    media_transfer: Any
    write_behind: Any
    emit_event: Callable[[str, Any], None]
    chunk_id: str = ""
    sink: Any = None
    chat_metadata_store: Any = None
    on_privacy_tokens: (
        Callable[[list[WaHistorySyncPrivacyTokenConversation]], Awaitable[None]] | None
    ) = None
    on_nct_salt: Callable[[bytes], Awaitable[None]] | None = None
    on_processed: Callable[[int], Awaitable[None]] | None = None
    me_jid: str | None = None


def _normalize_sync_type(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return _HISTORY_SYNC_TYPE_BY_NAME.get(value)
    to_number = getattr(value, "to_number", None)
    if callable(to_number):
        try:
            return int(to_number())
        except (TypeError, ValueError):
            return None
    return None


def _to_int(value: Any) -> int:
    if value is None or isinstance(value, bool):
        return 0
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value, 10)
        except ValueError:
            return 0
    to_number = getattr(value, "to_number", None)
    if callable(to_number):
        try:
            return int(to_number())
        except (TypeError, ValueError):
            return 0
    return 0


def _normalize_ephemeral_setting_seconds(value: int) -> int:
    return value // 1000 if value > 10_000_000_000 else value


async def run_history_sync_notification(
    deps: WaHistorySyncDeps, notification: MessageDict
) -> None:
    """Run the notification processor, logging (never raising) on failure."""
    try:
        await process_history_sync_notification(deps, notification)
    except Exception as error:
        deps.logger.warn(
            "failed to process history sync notification",
            {
                "syncType": notification.get("syncType"),
                "chunkOrder": notification.get("chunkOrder"),
                "message": str(to_error(error)),
            },
        )


async def process_history_sync_notification(
    deps: WaHistorySyncDeps, notification: MessageDict
) -> None:
    """Apply one history sync chunk (mirrors ``processHistorySyncNotification``)."""
    sync_type = _normalize_sync_type(notification.get("syncType"))
    if sync_type is None:
        deps.logger.debug("skipping history sync notification without syncType")
        return
    is_status_v3 = sync_type == _STATUS_V3_TYPE
    if sync_type not in _HANDLED_SYNC_TYPES and not (
        is_status_v3 and deps.sink is not None
    ):
        deps.logger.debug(
            "skipping unhandled history sync type", {"syncType": sync_type}
        )
        if is_status_v3 and deps.on_processed is not None:
            await deps.on_processed(sync_type)
        return

    blob = await open_history_blob_stream(
        deps.media_transfer,
        WaHistoryBlobSource(
            direct_path=notification.get("directPath"),
            media_key=notification.get("mediaKey"),
            file_sha256=notification.get("fileSha256"),
            file_enc_sha256=notification.get("fileEncSha256"),
        ),
        "history",
        "history sync",
        notification.get("initialHistBootstrapInlinePayload"),
    )

    event = await _apply_history_sync_chunk(deps, blob, sync_type)

    if not is_status_v3:
        deps.emit_event("history_sync_chunk", event)
    if deps.on_processed is not None:
        await deps.on_processed(sync_type)


async def _apply_history_sync_chunk(
    deps: WaHistorySyncDeps, blob: WaHistoryBlobStream, sync_type: int
) -> WaHistorySyncChunkEvent:
    try:
        sync = WAProto_pb2.HistorySync()
        # NOTE: `FromString` on this generated binding drops repeated
        # fields; `ParseFromString` round-trips correctly.
        sync.ParseFromString(bytes(blob.inflated))
    except Exception as error:
        failure = to_error(error)
        await _abort_history_sink(
            deps, WaHistorySyncChunkRef(id=deps.chunk_id, sync_type=sync_type), failure
        )
        raise failure

    now_ms = int(time.time() * 1000)
    pending_writes: list[Awaitable[None]] = []
    pn_to_lid: dict[str, str] = {}
    token_conversations: list[WaHistorySyncPrivacyTokenConversation] = []
    nct_salt: bytes | None = None
    conversations_count = 0
    messages_count = 0
    pushnames_count = 0
    inline_contacts_count = 0

    for conversation in sync.conversations:
        resolved_jid = conversation.id if conversation.id else ""
        if not resolved_jid:
            deps.logger.debug("skipping history sync conversation without thread jid")
            continue
        conversations_count += 1

        if conversation.pnJid:
            lid_jid = conversation.lidJid or conversation.accountLid
            if lid_jid:
                pn_to_lid[conversation.pnJid] = lid_jid

        if deps.on_privacy_tokens is not None and (
            conversation.tcToken
            or conversation.tcTokenTimestamp
            or conversation.tcTokenSenderTimestamp
        ):
            token_conversations.append(
                WaHistorySyncPrivacyTokenConversation(
                    jid=resolved_jid,
                    tc_token=bytes(conversation.tcToken)
                    if conversation.HasField("tcToken")
                    else None,
                    tc_token_timestamp=_to_int(conversation.tcTokenTimestamp) or None,
                    tc_token_sender_timestamp=_to_int(
                        conversation.tcTokenSenderTimestamp
                    )
                    or None,
                )
            )

        ephemeral_expiration = (
            int(conversation.ephemeralExpiration)
            if conversation.HasField("ephemeralExpiration")
            else None
        )
        ephemeral_setting_timestamp = (
            _normalize_ephemeral_setting_seconds(
                int(conversation.ephemeralSettingTimestamp)
            )
            if conversation.HasField("ephemeralSettingTimestamp")
            else None
        )
        if deps.chat_metadata_store is not None and ephemeral_expiration is not None:
            pending_writes.append(
                _guarded_chat_metadata(
                    deps,
                    resolved_jid,
                    ephemeral_expiration,
                    ephemeral_setting_timestamp,
                    now_ms,
                )
            )
        pending_writes.append(
            _guarded_persist_thread(
                deps,
                resolved_jid,
                conversation,
                ephemeral_expiration,
                ephemeral_setting_timestamp,
            )
        )

        if _is_user_jid_like(resolved_jid) or (
            conversation.lidJid or conversation.accountLid
        ):
            contact_display = conversation.displayName or None
            contact_lid = conversation.lidJid or conversation.accountLid or None
            contact_pn = conversation.pnJid or None
            if contact_display or contact_lid or contact_pn:
                pending_writes.append(
                    _guarded_persist_contact(
                        deps,
                        contact_lid or resolved_jid,
                        contact_display,
                        None,
                        contact_pn,
                        now_ms,
                    )
                )

        for history_msg in conversation.messages:
            web_msg = history_msg.message
            if not web_msg.key.id or not web_msg.HasField("message"):
                continue
            stored = _to_stored_history_message(web_msg)
            if stored is None:
                continue
            author_jid = resolve_web_message_info_author(
                proto_message_to_dict(web_msg), deps.me_jid, resolved_jid
            )
            group_or_broadcast = is_group_jid(resolved_jid) or is_broadcast_jid(
                resolved_jid
            )
            pending_writes.append(
                _guarded_persist_message(
                    deps,
                    stored["id"],
                    resolved_jid,
                    author_jid if group_or_broadcast else (author_jid or resolved_jid),
                    author_jid if group_or_broadcast else None,
                    stored["from_me"],
                    stored["timestamp_ms"],
                    stored["message_bytes"],
                )
            )
            messages_count += 1
            if deps.sink is not None:
                await _deliver_sink_item(
                    deps,
                    WaHistorySyncChunkRef(id=deps.chunk_id, sync_type=sync_type),
                    {
                        "kind": "conversations.messages",
                        "conversationId": resolved_jid,
                        "value": proto_message_to_dict(history_msg),
                    },
                )

        if deps.sink is not None:
            await _deliver_sink_item(
                deps,
                WaHistorySyncChunkRef(id=deps.chunk_id, sync_type=sync_type),
                {
                    "kind": "conversations",
                    "value": proto_message_to_dict(conversation),
                },
            )

    for pushname in sync.pushnames:
        pushnames_count += 1
        if not pushname.id:
            continue
        lid_jid = pn_to_lid.get(pushname.id)
        pending_writes.append(
            _guarded_persist_contact(
                deps,
                lid_jid or pushname.id,
                None,
                pushname.pushname or None,
                pushname.id if lid_jid else None,
                now_ms,
            )
        )
        if deps.sink is not None:
            await _deliver_sink_item(
                deps,
                WaHistorySyncChunkRef(id=deps.chunk_id, sync_type=sync_type),
                {"kind": "pushnames", "value": proto_message_to_dict(pushname)},
            )

    for contact in sync.inlineContacts:
        inline_contacts_count += 1
        jid = contact.lidJid or contact.pnJid
        if not jid:
            continue
        display_name = contact.fullName or contact.firstName or None
        if not display_name and not contact.pnJid:
            continue
        if contact.pnJid and contact.lidJid:
            pn_to_lid[contact.pnJid] = contact.lidJid
        pending_writes.append(
            _guarded_persist_contact(
                deps, jid, display_name, None, contact.pnJid or None, now_ms
            )
        )

    for mapping in sync.phoneNumberToLidMappings:
        if mapping.pnJid and mapping.lidJid:
            pn_to_lid[mapping.pnJid] = mapping.lidJid

    for pn_jid, lid_jid in pn_to_lid.items():
        pending_writes.append(
            _guarded_persist_contact(deps, lid_jid, None, None, pn_jid, now_ms)
        )

    if sync.HasField("nctSalt"):
        nct_salt = bytes(sync.nctSalt)
    if deps.on_privacy_tokens is not None and token_conversations:
        pending_writes.append(
            _guarded_hook(deps.on_privacy_tokens(token_conversations))
        )
    if deps.on_nct_salt is not None and nct_salt:
        pending_writes.append(_guarded_hook(deps.on_nct_salt(nct_salt)))

    await blob.verified
    await flush_pending_writes(pending_writes)

    chunk_order = sync.chunkOrder if sync.HasField("chunkOrder") else None
    progress = sync.progress if sync.HasField("progress") else None
    event = WaHistorySyncChunkEvent(
        id=deps.chunk_id,
        sync_type=sync_type,
        messages_count=messages_count,
        conversations_count=conversations_count,
        pushnames_count=pushnames_count,
        inline_contacts_count=inline_contacts_count,
        chunk_order=chunk_order,
        progress=progress,
    )
    deps.logger.info(
        "decoded history sync chunk",
        {
            "syncType": sync_type,
            "chunkOrder": chunk_order,
            "progress": progress,
            "conversations": conversations_count,
            "messages": messages_count,
            "pushnames": pushnames_count,
            "inlineContacts": inline_contacts_count,
        },
    )
    if deps.sink is not None and hasattr(deps.sink, "commit"):
        commit = deps.sink.commit
        result = commit(event)
        if isinstance(result, Awaitable):
            await result
    return event


def _to_stored_history_message(web_msg: Any) -> dict[str, Any] | None:
    if not web_msg.key.id or not web_msg.HasField("message"):
        return None
    timestamp_ms = int(web_msg.messageTimestamp) * 1000
    return {
        "id": web_msg.key.id,
        "from_me": web_msg.key.fromMe is True,
        "timestamp_ms": timestamp_ms or None,
        "message_bytes": web_msg.message.SerializeToString(),
    }


async def _abort_history_sink(
    deps: WaHistorySyncDeps, chunk: WaHistorySyncChunkRef, error: Exception
) -> None:
    abort = getattr(deps.sink, "abort", None) if deps.sink is not None else None
    if abort is None:
        return
    try:
        result = abort(chunk, error)
        if isinstance(result, Awaitable):
            await result
    except Exception as abort_error:
        deps.logger.warn(
            "history sync sink abort failed",
            {"id": chunk.id, "message": str(to_error(abort_error))},
        )


async def _deliver_sink_item(
    deps: WaHistorySyncDeps, chunk: WaHistorySyncChunkRef, item: dict[str, Any]
) -> None:
    if deps.sink is None:
        return
    result = deps.sink.item(item, chunk)
    if isinstance(result, Awaitable):
        await result


async def _guarded_persist_message(
    deps: WaHistorySyncDeps,
    id: str,
    thread_jid: str,
    sender_jid: str | None,
    participant_jid: str | None,
    from_me: bool,
    timestamp_ms: int | None,
    message_bytes: bytes,
) -> None:
    try:
        from zapy._store.contracts.message import WaStoredMessageRecord

        await deps.write_behind.persist_message_async(
            WaStoredMessageRecord(
                id=id,
                thread_jid=thread_jid,
                sender_jid=sender_jid,
                participant_jid=participant_jid,
                from_me=from_me,
                timestamp_ms=timestamp_ms,
                message_bytes=message_bytes,
            )
        )
    except Exception:
        pass


def _optional_field(message: Any, name: str) -> Any | None:
    try:
        if message.HasField(name):
            return getattr(message, name)
    except (ValueError, AttributeError):
        return getattr(message, name, None)
    return None


async def _guarded_persist_thread(
    deps: WaHistorySyncDeps,
    jid: str,
    conversation: Any,
    ephemeral_expiration: int | None,
    ephemeral_setting_timestamp: int | None,
) -> None:
    try:
        from zapy._store.contracts.thread import WaStoredThreadRecord

        mute_end_time = _optional_field(conversation, "muteEndTime")
        await deps.write_behind.persist_thread_async(
            WaStoredThreadRecord(
                jid=jid,
                name=_optional_field(conversation, "name"),
                unread_count=_optional_field(conversation, "unreadCount"),
                archived=_optional_field(conversation, "archived"),
                pinned=_optional_field(conversation, "pinned"),
                mute_end_ms=_to_int(mute_end_time)
                if mute_end_time is not None
                else None,
                marked_as_unread=_optional_field(conversation, "markedAsUnread"),
                ephemeral_expiration=ephemeral_expiration,
                ephemeral_setting_timestamp=ephemeral_setting_timestamp,
            )
        )
    except Exception:
        pass


async def _guarded_persist_contact(
    deps: WaHistorySyncDeps,
    jid: str,
    display_name: str | None,
    push_name: str | None,
    phone_number: str | None,
    now_ms: int,
) -> None:
    try:
        from zapy._store.contracts.contact import WaStoredContactRecord

        await deps.write_behind.persist_contact_async(
            WaStoredContactRecord(
                jid=jid,
                display_name=display_name,
                push_name=push_name,
                phone_number=phone_number,
                last_updated_ms=now_ms,
            )
        )
    except Exception:
        pass


async def _guarded_chat_metadata(
    deps: WaHistorySyncDeps,
    chat_jid: str,
    ephemeral_expiration: int,
    ephemeral_setting_timestamp: int | None,
    now_ms: int,
) -> None:
    try:
        from zapy._store.contracts.chat_metadata import WaChatMetadataSnapshot

        await deps.chat_metadata_store.upsert_chat_metadata(
            WaChatMetadataSnapshot(
                chat_jid=chat_jid,
                ephemeral_expiration=ephemeral_expiration,
                ephemeral_setting_timestamp=ephemeral_setting_timestamp,
                updated_at_ms=now_ms,
            )
        )
    except Exception as error:
        deps.logger.debug(
            "failed to cache history sync chat metadata",
            {"jid": chat_jid, "message": str(to_error(error))},
        )


async def _guarded_hook(awaitable: Awaitable[None]) -> None:
    try:
        await awaitable
    except Exception:
        pass


__all__: list[str] = [
    "CONVERSATION_FIELDS",
    "HISTORY_SYNC_FIELDS",
    "HISTORY_SYNC_MAX_PARKED_MESSAGES",
    "HISTORY_SYNC_MAX_PENDING_WRITES",
    "WaHistorySyncChunkEvent",
    "WaHistorySyncChunkRef",
    "WaHistorySyncDeps",
    "WaHistorySyncPrivacyTokenConversation",
    "process_history_sync_notification",
    "run_history_sync_notification",
]
