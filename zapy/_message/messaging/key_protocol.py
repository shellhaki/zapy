"""App-state sync key request/share protocol (mirrors ``key-protocol.ts``)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any

from zapy._infra.log import Logger
from zapy._message.client import WaMessagePublishResult
from zapy._message.messaging import normalize_device_jid
from zapy._message.messaging.fanout import DeviceFanoutResolver, FanoutCredentials
from zapy._util.bytes import bytes_to_hex

# Valid app-state sync key ids are exactly 6 bytes: a 2-byte device id plus a
# 4-byte big-endian epoch. A primary must never emit a malformed key.
APP_STATE_SYNC_KEY_ID_LENGTH: int = 6

# Verbatim ``proto.Message.ProtocolMessage.Type`` rows used by this protocol.
APP_STATE_SYNC_KEY_REQUEST_TYPE: int = 7
APP_STATE_SYNC_KEY_SHARE_TYPE: int = 6


@dataclass(frozen=True, slots=True)
class WaAppStateSyncKey:
    """One app-state sync key (structural view of ``WaAppStateSyncKey``)."""

    key_id: bytes = b""
    key_data: bytes = b""
    timestamp: int = 0
    fingerprint: bytes | None = None


PublishProtocolMessageToDeviceFn = Callable[
    [str, dict[str, Any]], Awaitable[WaMessagePublishResult]
]


class AppStateSyncKeyProtocol:
    """Requests missing app-state sync keys and shares owned keys with peers."""

    def __init__(
        self,
        *,
        publish_protocol_message_to_device: PublishProtocolMessageToDeviceFn,
        fanout_resolver: DeviceFanoutResolver,
        get_current_credentials: Callable[[], FanoutCredentials | None],
        logger: Logger,
    ) -> None:
        self._publish = publish_protocol_message_to_device
        self._fanout_resolver = fanout_resolver
        self._get_current_credentials = get_current_credentials
        self._logger = logger

    def _require_current_identity(self, context: str) -> None:
        credentials = self._get_current_credentials()
        if credentials is not None and (credentials.me_jid or credentials.me_lid):
            return
        raise ValueError(f"{context} requires registered identity")

    async def request_keys(self, key_ids: Sequence[bytes | bytearray]) -> Sequence[str]:
        """Ask every peer device for ``key_ids``; returns the devices asked."""
        self._require_current_identity("requestKeys")

        normalized_key_ids: list[bytes] = []
        seen_key_ids: set[str] = set()
        for key_id in key_ids:
            if len(key_id) == 0:
                continue
            key_hex = bytes_to_hex(key_id)
            if key_hex in seen_key_ids:
                continue
            seen_key_ids.add(key_hex)
            normalized_key_ids.append(bytes(key_id))
        if len(normalized_key_ids) == 0:
            return []

        peer_device_jids = await self._fanout_resolver.resolve_own_peer_device_jids()
        if len(peer_device_jids) == 0:
            self._logger.warn(
                "app-state sync key request skipped: no peer devices available",
                {"keys": len(normalized_key_ids)},
            )
            return []

        protocol_message: dict[str, Any] = {
            "type": APP_STATE_SYNC_KEY_REQUEST_TYPE,
            "appStateSyncKeyRequest": {
                "keyIds": [{"keyId": key_id} for key_id in normalized_key_ids]
            },
        }

        publish_results = await asyncio.gather(
            *(
                self._publish(device_jid, protocol_message)
                for device_jid in peer_device_jids
            ),
            return_exceptions=True,
        )
        failed_publishes = sum(
            1 for result in publish_results if isinstance(result, BaseException)
        )
        if failed_publishes > 0:
            self._logger.warn(
                "some app-state sync key requests failed",
                {"total": len(peer_device_jids), "failed": failed_publishes},
            )

        self._logger.info(
            "app-state sync key request sent to peer devices",
            {
                "devices": len(peer_device_jids),
                "keys": len(normalized_key_ids),
                "keyIds": ",".join(
                    bytes_to_hex(key_id) for key_id in normalized_key_ids
                ),
            },
        )
        return list(peer_device_jids)

    async def send_key_share(
        self,
        to_device_jid: str,
        keys: Sequence[WaAppStateSyncKey],
        missing_key_ids: Sequence[bytes | bytearray] = (),
    ) -> None:
        """Share owned keys (plus orphan placeholders) with one peer device."""
        self._require_current_identity("sendKeyShare")

        normalized_to = normalize_device_jid(to_device_jid)
        seen_key_ids: set[str] = set()
        key_share_entries: list[dict[str, Any]] = []
        shared_key_count = 0
        dropped_key_ids: list[str] = []
        for key in keys:
            if len(key.key_id) != APP_STATE_SYNC_KEY_ID_LENGTH:
                dropped_key_ids.append(bytes_to_hex(key.key_id))
                continue
            key_hex = bytes_to_hex(key.key_id)
            if key_hex in seen_key_ids:
                continue
            seen_key_ids.add(key_hex)
            shared_key_count += 1
            entry: dict[str, Any] = {
                "keyId": {"keyId": bytes(key.key_id)},
                "keyData": {
                    "keyData": bytes(key.key_data),
                    "timestamp": key.timestamp,
                },
            }
            if key.fingerprint is not None:
                entry["keyData"]["fingerprint"] = bytes(key.fingerprint)
            key_share_entries.append(entry)
        for key_id in missing_key_ids:
            if len(key_id) != APP_STATE_SYNC_KEY_ID_LENGTH:
                if len(key_id) > 0:
                    dropped_key_ids.append(bytes_to_hex(key_id))
                continue
            key_hex = bytes_to_hex(key_id)
            if key_hex in seen_key_ids:
                continue
            seen_key_ids.add(key_hex)
            key_share_entries.append({"keyId": {"keyId": bytes(key_id)}})
        if len(dropped_key_ids) > 0:
            self._logger.warn(
                "app-state refusing to share malformed sync keys: "
                "keyId byte length must be 6",
                {
                    "droppedCount": len(dropped_key_ids),
                    "totalExpected": len(keys) + len(missing_key_ids),
                    "sample": dropped_key_ids[:5],
                },
            )

        protocol_message: dict[str, Any] = {
            "type": APP_STATE_SYNC_KEY_SHARE_TYPE,
            "appStateSyncKeyShare": {"keys": key_share_entries},
        }

        await self._publish(normalized_to, protocol_message)

        self._logger.info(
            "app-state sync key share sent",
            {
                "to": normalized_to,
                "keys": shared_key_count,
                "orphanKeys": len(key_share_entries) - shared_key_count,
            },
        )


def create_app_state_sync_key_protocol(
    *,
    publish_protocol_message_to_device: PublishProtocolMessageToDeviceFn,
    fanout_resolver: DeviceFanoutResolver,
    get_current_credentials: Callable[[], FanoutCredentials | None],
    logger: Logger,
) -> AppStateSyncKeyProtocol:
    """Build an :class:`AppStateSyncKeyProtocol` from its publish hooks."""
    return AppStateSyncKeyProtocol(
        publish_protocol_message_to_device=publish_protocol_message_to_device,
        fanout_resolver=fanout_resolver,
        get_current_credentials=get_current_credentials,
        logger=logger,
    )


__all__ = [
    "APP_STATE_SYNC_KEY_ID_LENGTH",
    "APP_STATE_SYNC_KEY_REQUEST_TYPE",
    "APP_STATE_SYNC_KEY_SHARE_TYPE",
    "AppStateSyncKeyProtocol",
    "PublishProtocolMessageToDeviceFn",
    "WaAppStateSyncKey",
    "create_app_state_sync_key_protocol",
]
