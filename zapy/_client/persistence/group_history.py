"""Group-history bundle processing (mirrors ``persistence/group-history.ts``)."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from zapy._client.persistence.history_blob import (
    WaHistoryBlobSource,
    flush_pending_writes,
    open_history_blob_stream,
)
from zapy._infra.log import Logger
from zapy._message.encode.content import MessageDict
from zapy._message.kinds.group_history import stream_group_history_bundle
from zapy._message.primitives.incoming import (
    is_group_jid,
    resolve_web_message_info_author,
    to_user_jid,
)
from zapy._proto import WAProto_pb2
from zapy._util.primitives import to_error

GROUP_HISTORY_MAX_RECORD_BYTES: int = 16 * 1024 * 1024
GROUP_HISTORY_MAX_PENDING_WRITES: int = 1024


@dataclass(frozen=True, slots=True)
class WaGroupHistoryBundleInput:
    """Bundle carrier (mirrors ``WaGroupHistoryBundleInput``)."""

    bundle: MessageDict
    group_jid: str = ""
    sender_jid: str | None = None
    bundle_message_id: str | None = None
    sent_at_seconds: int | None = None


@dataclass(frozen=True, slots=True)
class WaGroupHistoryDeps:
    """Bundle processor dependencies (mirrors ``WaGroupHistoryDeps``)."""

    logger: Logger
    media_transfer: Any
    write_behind: Any
    emit_event: Callable[[str, Any], None]
    me_jid: str | None = None
    me_lid: str | None = None
    get_ab_prop_number: Callable[[str], int] | None = None


@dataclass(frozen=True, slots=True)
class WaGroupHistoryBundleEvent:
    """Bundle outcome event (mirrors ``WaGroupHistoryBundleEvent``)."""

    group_jid: str
    messages_count: int
    out_of_window_pins_count: int
    dropped_count: int
    sender_jid: str | None = None
    bundle_message_id: str | None = None
    oldest_timestamp_ms: int | None = None
    history_receivers: tuple[str, ...] = ()


def _message_dict_to_bytes(data: MessageDict) -> bytes:
    """Serialize a ``MessageDict`` back to protobuf bytes."""
    message = WAProto_pb2.Message()
    _merge_message(message, data)
    return bytes(message.SerializeToString())


def _merge_message(message: Any, data: MessageDict) -> None:
    descriptor = message.DESCRIPTOR
    for key, value in data.items():
        field = descriptor.fields_by_name.get(key)
        if field is None or value is None:
            continue
        if field.is_repeated:
            container = getattr(message, key)
            if field.cpp_type == field.CPPTYPE_MESSAGE:
                for item in value:
                    if isinstance(item, dict):
                        _merge_message(container.add(), item)
            elif isinstance(value, (bytes, bytearray)):
                container.append(bytes(value))
            else:
                try:
                    container.extend(value)
                except (TypeError, ValueError):
                    continue
        elif field.cpp_type == field.CPPTYPE_MESSAGE:
            if isinstance(value, dict):
                _merge_message(getattr(message, key), value)
        else:
            try:
                if field.cpp_type == field.CPPTYPE_BYTES and isinstance(
                    value, (bytearray, memoryview)
                ):
                    setattr(message, key, bytes(value))
                else:
                    setattr(message, key, value)
            except (TypeError, ValueError):
                continue


async def run_group_history_bundle(
    deps: WaGroupHistoryDeps, input: WaGroupHistoryBundleInput
) -> None:
    """Run the bundle processor, logging (never raising) on failure."""
    try:
        await process_group_history_bundle(deps, input)
    except Exception as error:
        deps.logger.warn(
            "failed to process group history bundle",
            {
                "groupJid": input.group_jid,
                "id": input.bundle_message_id,
                "message": str(to_error(error)),
            },
        )


async def process_group_history_bundle(
    deps: WaGroupHistoryDeps, input: WaGroupHistoryBundleInput
) -> None:
    """Apply one group history bundle (mirrors ``processGroupHistoryBundle``)."""
    logger = deps.logger.child(
        {"groupJid": input.group_jid, "id": input.bundle_message_id}
    )

    if not is_group_jid(input.group_jid):
        logger.debug("skipping group history bundle outside a group")
        return
    if not _is_history_receiver(deps, input.bundle):
        logger.debug("skipping group history bundle not addressed to this account")
        return

    now_ms = int(time.time() * 1000)
    bundle_ttl_seconds = (
        deps.get_ab_prop_number(
            "group_history_bundle_time_limit_receiver_enforcement_secs"
        )
        if deps.get_ab_prop_number is not None
        else 0
    )
    if (
        input.sent_at_seconds is not None
        and now_ms > (input.sent_at_seconds + bundle_ttl_seconds) * 1000
    ):
        logger.debug(
            "skipping expired group history bundle",
            {
                "sentAtSeconds": input.sent_at_seconds,
                "bundleTtlSeconds": bundle_ttl_seconds,
            },
        )
        return

    metadata = input.bundle.get("messageHistoryMetadata") or {}
    blob = await open_history_blob_stream(
        deps.media_transfer,
        WaHistoryBlobSource(
            direct_path=input.bundle.get("directPath"),
            media_key=input.bundle.get("mediaKey"),
            file_sha256=input.bundle.get("fileSha256"),
            file_enc_sha256=input.bundle.get("fileEncSha256"),
        ),
        "group-history",
        "group history bundle",
    )

    message_ttl_seconds = (
        deps.get_ab_prop_number(
            "group_history_messages_time_limit_receiver_enforcement_secs"
        )
        if deps.get_ab_prop_number is not None
        else 0
    )
    pending_writes: list[Awaitable[None]] = []
    dropped = {"foreignChat": 0, "ephemeralExpired": 0, "tooOld": 0, "stub": 0}

    messages_count = 0
    out_of_window_pins_count = 0
    oldest_timestamp_ms: int | None = None

    def on_message(web_msg: MessageDict, out_of_window: bool) -> None:
        nonlocal messages_count, out_of_window_pins_count, oldest_timestamp_ms
        if out_of_window:
            out_of_window_pins_count += 1
        key = web_msg.get("key") or {}
        if not key.get("id") or not web_msg.get("message"):
            dropped["stub"] += 1
            return
        if key.get("remoteJid") and key.get("remoteJid") != input.group_jid:
            dropped["foreignChat"] += 1
            return
        timestamp_seconds = _to_number(web_msg.get("messageTimestamp"))
        if _is_ephemeral_expired(web_msg, timestamp_seconds, now_ms):
            dropped["ephemeralExpired"] += 1
            return
        if (
            not out_of_window
            and timestamp_seconds > 0
            and (timestamp_seconds + 2 * message_ttl_seconds) * 1000 < now_ms
        ):
            dropped["tooOld"] += 1
            return

        timestamp_ms = timestamp_seconds * 1000
        if timestamp_ms > 0 and (
            oldest_timestamp_ms is None or timestamp_ms < oldest_timestamp_ms
        ):
            oldest_timestamp_ms = timestamp_ms
        author_jid = resolve_web_message_info_author(
            web_msg, deps.me_jid, input.group_jid
        )
        record = {
            "id": key.get("id"),
            "thread_jid": input.group_jid,
            "sender_jid": author_jid,
            "participant_jid": author_jid,
            "from_me": key.get("fromMe") is True,
            "timestamp_ms": timestamp_ms or None,
            "message_bytes": _message_dict_to_bytes(web_msg.get("message") or {}),
        }
        pending_writes.append(_guarded_persist(deps, record))
        messages_count += 1

    try:
        stream_group_history_bundle(
            blob.inflated, on_message, GROUP_HISTORY_MAX_RECORD_BYTES
        )
    except Exception as error:
        await flush_pending_writes(list(pending_writes))
        pending_writes.clear()
        try:
            await blob.verified
        except Exception:
            pass
        raise to_error(error)

    await blob.verified
    await flush_pending_writes(pending_writes)

    dropped_count = (
        dropped["foreignChat"]
        + dropped["ephemeralExpired"]
        + dropped["tooOld"]
        + dropped["stub"]
    )
    logger.debug(
        "processed group history bundle",
        {
            "messagesCount": messages_count,
            "outOfWindowPinsCount": out_of_window_pins_count,
            "droppedCount": dropped_count,
            "dropped": dict(dropped),
        },
    )

    receivers = metadata.get("historyReceivers") or []
    deps.emit_event(
        "group_history_bundle",
        WaGroupHistoryBundleEvent(
            group_jid=input.group_jid,
            sender_jid=input.sender_jid,
            bundle_message_id=input.bundle_message_id,
            messages_count=messages_count,
            out_of_window_pins_count=out_of_window_pins_count,
            dropped_count=dropped_count,
            oldest_timestamp_ms=oldest_timestamp_ms,
            history_receivers=tuple(receivers),
        ),
    )


def _is_history_receiver(deps: WaGroupHistoryDeps, bundle: MessageDict) -> bool:
    metadata = bundle.get("messageHistoryMetadata") or {}
    receivers = metadata.get("historyReceivers") or []
    if not receivers:
        return False
    me_user_jid = to_user_jid(deps.me_jid) if deps.me_jid else None
    me_user_lid = to_user_jid(deps.me_lid) if deps.me_lid else None
    if not me_user_jid and not me_user_lid:
        return False
    for receiver in receivers:
        if not isinstance(receiver, str):
            continue
        try:
            normalized = to_user_jid(receiver)
        except ValueError:
            continue
        if normalized == me_user_jid or normalized == me_user_lid:
            return True
    return False


def _to_number(value: Any) -> int:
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


def _is_ephemeral_expired(
    web_msg: MessageDict, timestamp_seconds: int, now_ms: int
) -> bool:
    duration = web_msg.get("ephemeralDuration") or 0
    if not duration:
        return False
    start_seconds = (
        _to_number(web_msg.get("ephemeralStartTimestamp")) or timestamp_seconds
    )
    if start_seconds <= 0:
        return False
    return (start_seconds + int(duration)) * 1000 <= now_ms


async def _guarded_persist(deps: WaGroupHistoryDeps, record: dict[str, Any]) -> None:
    try:
        from zapy._store.contracts.message import WaStoredMessageRecord

        await deps.write_behind.persist_message_async(
            WaStoredMessageRecord(
                id=record["id"],
                thread_jid=record["thread_jid"],
                sender_jid=record.get("sender_jid"),
                participant_jid=record.get("participant_jid"),
                from_me=record.get("from_me", False),
                timestamp_ms=record.get("timestamp_ms"),
                message_bytes=record.get("message_bytes"),
            )
        )
    except Exception:
        pass


__all__: list[str] = [
    "GROUP_HISTORY_MAX_PENDING_WRITES",
    "GROUP_HISTORY_MAX_RECORD_BYTES",
    "WaGroupHistoryBundleEvent",
    "WaGroupHistoryBundleInput",
    "WaGroupHistoryDeps",
    "process_group_history_bundle",
    "run_group_history_bundle",
]
