"""Per-device fanout resolution (mirrors ``src/client/messaging/fanout.ts``)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Protocol

from zapy._infra.log import Logger
from zapy._message.messaging import (
    PromiseDedup,
    normalize_device_jid,
    split_jid,
    to_user_jid,
)
from zapy._util.primitives import to_error


class DeviceListEntry(Protocol):
    """One user's synced companion devices (structural view of the sync API)."""

    @property
    def jid(self) -> str: ...
    @property
    def device_jids(self) -> Sequence[str]: ...


class DeviceListSync(Protocol):
    """Structural view of ``SignalDeviceSyncApi`` used by the fanout resolver."""

    async def sync_device_list(
        self, user_jids: Sequence[str]
    ) -> Sequence[DeviceListEntry]: ...


class FanoutCredentials(Protocol):
    """Own identity rows the resolver reads (``WaAuthCredentials`` satisfies)."""

    @property
    def me_jid(self) -> str | None: ...
    @property
    def me_lid(self) -> str | None: ...


class DeviceFanoutResolver:
    """Resolves which device JIDs an outgoing message must be fanned out to."""

    def __init__(
        self,
        *,
        signal_device_sync: DeviceListSync,
        get_current_credentials: Callable[[], FanoutCredentials | None],
        logger: Logger,
    ) -> None:
        self._signal_device_sync = signal_device_sync
        self._get_current_credentials = get_current_credentials
        self._logger = logger
        self._dedup = PromiseDedup()

    async def resolve_direct_fanout_device_jids(
        self, recipient_jid: str, self_device_jid_for_recipient: str
    ) -> Sequence[str]:
        """Direct-chat fanout: recipient devices plus our own other devices."""
        recipient_user_jid = to_user_jid(recipient_jid)
        me_user_jid = to_user_jid(self_device_jid_for_recipient)
        if recipient_user_jid == me_user_jid:
            targets = [recipient_user_jid]
        else:
            targets = [recipient_user_jid, me_user_jid]

        try:
            synced = await self._signal_device_sync.sync_device_list(targets)
            by_user: dict[str, Sequence[str]] = {}
            for entry in synced:
                by_user[to_user_jid(entry.jid)] = entry.device_jids

            fanout: list[str] = []
            seen: set[str] = set()
            recipient_devices = by_user.get(recipient_user_jid, [])
            if len(recipient_devices) == 0:
                fanout.append(recipient_user_jid)
                seen.add(recipient_user_jid)
            else:
                for device_jid in recipient_devices:
                    if device_jid not in seen:
                        seen.add(device_jid)
                        fanout.append(device_jid)

            me_devices = by_user.get(me_user_jid, [])
            normalized_me_jid = normalize_device_jid(self_device_jid_for_recipient)
            for device_jid in me_devices:
                if normalize_device_jid(device_jid) == normalized_me_jid:
                    continue
                if device_jid not in seen:
                    seen.add(device_jid)
                    fanout.append(device_jid)
            return fanout
        except Exception as error:  # noqa: BLE001 - sync failure falls back to direct
            converted = to_error(error)
            self._logger.debug(
                "signal device fanout sync failed, falling back to direct recipient",
                {
                    "to": recipient_jid,
                    "message": converted.args[0] if converted.args else str(converted),
                },
            )
            return [recipient_user_jid]

    async def resolve_group_participant_device_jids(
        self, participant_user_jids: Sequence[str]
    ) -> Sequence[str]:
        """Group fanout, deduped per participant set; excludes our own devices."""
        return await self._dedup.run(
            f"group:{','.join(participant_user_jids)}",
            lambda: self._resolve_group_participant_device_jids_inner(
                participant_user_jids
            ),
        )

    async def _resolve_group_participant_device_jids_inner(
        self, participant_user_jids: Sequence[str]
    ) -> Sequence[str]:
        me_device_jids: set[str] = set()
        credentials = self._get_current_credentials()
        me_jid = credentials.me_jid if credentials else None
        if me_jid:
            try:
                me_device_jids.add(normalize_device_jid(me_jid))
            except Exception as error:  # noqa: BLE001 - malformed me jid is skipped
                converted = to_error(error)
                self._logger.trace(
                    "ignoring malformed me jid",
                    {
                        "meJid": me_jid,
                        "message": converted.args[0]
                        if converted.args
                        else str(converted),
                    },
                )

        me_lid = credentials.me_lid if credentials else None
        if me_lid and "@" in me_lid:
            try:
                me_device_jids.add(normalize_device_jid(me_lid))
            except Exception as error:  # noqa: BLE001 - malformed me lid is skipped
                converted = to_error(error)
                self._logger.trace(
                    "ignoring malformed me lid jid",
                    {
                        "meLid": me_lid,
                        "message": converted.args[0]
                        if converted.args
                        else str(converted),
                    },
                )

        candidate_user_set: set[str] = set()
        for participant_jid in participant_user_jids:
            candidate_user_set.add(participant_jid)
        candidate_users = list(candidate_user_set)
        if len(candidate_users) == 0:
            return []

        try:
            synced = await self._signal_device_sync.sync_device_list(candidate_users)
            fanout: list[str] = []
            seen: set[str] = set()
            for entry in synced:
                if len(entry.device_jids) == 0:
                    normalized_entry_jid = normalize_device_jid(entry.jid)
                    if normalized_entry_jid in me_device_jids:
                        continue
                    if normalized_entry_jid not in seen:
                        seen.add(normalized_entry_jid)
                        fanout.append(normalized_entry_jid)
                    continue
                for device_jid in entry.device_jids:
                    normalized_device_jid = normalize_device_jid(device_jid)
                    if normalized_device_jid in me_device_jids:
                        continue
                    if normalized_device_jid not in seen:
                        seen.add(normalized_device_jid)
                        fanout.append(normalized_device_jid)
            return fanout
        except Exception as error:  # noqa: BLE001 - sync failure falls back to users
            converted = to_error(error)
            self._logger.debug(
                "group participant device sync failed, "
                "falling back to participant user jids",
                {
                    "participants": len(candidate_users),
                    "message": converted.args[0] if converted.args else str(converted),
                },
            )
            fallback_jids: set[str] = set()
            for candidate_jid in candidate_users:
                try:
                    normalized_candidate_jid = normalize_device_jid(candidate_jid)
                    if normalized_candidate_jid in me_device_jids:
                        continue
                    fallback_jids.add(normalized_candidate_jid)
                except Exception as fallback_error:  # noqa: BLE001 - skip malformed
                    fallback_converted = to_error(fallback_error)
                    self._logger.trace(
                        "ignoring malformed participant jid in fallback "
                        "fanout resolution",
                        {
                            "participantJid": candidate_jid,
                            "message": fallback_converted.args[0]
                            if fallback_converted.args
                            else str(fallback_converted),
                        },
                    )
            return list(fallback_jids)

    async def resolve_own_peer_device_jids(self) -> Sequence[str]:
        """Our own other devices (app-state key request targets, self excluded)."""
        credentials = self._get_current_credentials()
        me_jid = credentials.me_jid if credentials else None
        if not me_jid:
            raise ValueError("resolveOwnPeerDeviceJids requires registered meJid")
        me_user_jid = to_user_jid(me_jid)
        me_devices: set[str] = set()
        me_devices.add(normalize_device_jid(me_jid))

        me_lid = credentials.me_lid if credentials else None
        if me_lid and "@" in me_lid:
            try:
                me_devices.add(normalize_device_jid(me_lid))
            except Exception as error:  # noqa: BLE001 - malformed me lid is skipped
                converted = to_error(error)
                self._logger.trace(
                    "ignoring malformed me lid jid while resolving peer devices",
                    {
                        "meLid": me_lid,
                        "message": converted.args[0]
                        if converted.args
                        else str(converted),
                    },
                )

        try:
            synced = await self._signal_device_sync.sync_device_list([me_user_jid])
            peer_devices: set[str] = set()
            for entry in synced:
                source_devices = (
                    entry.device_jids if len(entry.device_jids) > 0 else [entry.jid]
                )
                for device_jid in source_devices:
                    try:
                        normalized = normalize_device_jid(device_jid)
                        if normalized in me_devices:
                            continue
                        peer_devices.add(normalized)
                    except Exception as device_error:  # noqa: BLE001 - skip malformed
                        device_converted = to_error(device_error)
                        self._logger.trace(
                            "ignoring malformed peer device jid while resolving "
                            "app-state peers",
                            {
                                "deviceJid": device_jid,
                                "message": device_converted.args[0]
                                if device_converted.args
                                else str(device_converted),
                            },
                        )
            return list(peer_devices)
        except Exception as error:  # noqa: BLE001 - peer sync failure yields no peers
            converted = to_error(error)
            self._logger.warn(
                "failed to resolve peer devices for app-state key request",
                {
                    "message": converted.args[0] if converted.args else str(converted),
                },
            )
            return []

    def resolve_self_device_jid_for_recipient(
        self,
        recipient_jid: str,
        me_jid: str,
        me_lid: str | None,
    ) -> str:
        """Our own device JID for a recipient: LID form for LID chats, else PN."""
        if split_jid(recipient_jid)[1] != "lid":
            return me_jid
        if not me_lid or "@" not in me_lid:
            return me_jid
        return me_lid


def create_device_fanout_resolver(
    *,
    signal_device_sync: DeviceListSync,
    get_current_credentials: Callable[[], FanoutCredentials | None],
    logger: Logger,
) -> DeviceFanoutResolver:
    """Build a :class:`DeviceFanoutResolver` from its sync and identity hooks."""
    return DeviceFanoutResolver(
        signal_device_sync=signal_device_sync,
        get_current_credentials=get_current_credentials,
        logger=logger,
    )


__all__ = [
    "DeviceFanoutResolver",
    "DeviceListEntry",
    "DeviceListSync",
    "FanoutCredentials",
    "create_device_fanout_resolver",
]
