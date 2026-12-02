"""Port of the fanout sections of ``messaging.test.ts``."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from zapy._infra.log import create_noop_logger
from zapy._message.messaging.fanout import (
    DeviceListSync,
    create_device_fanout_resolver,
)

_LOGGER = create_noop_logger()


@dataclass(frozen=True, slots=True)
class _Entry:
    jid: str
    device_jids: Sequence[str]


@dataclass(frozen=True, slots=True)
class _Creds:
    me_jid: str | None = None
    me_lid: str | None = None


class _Sync(DeviceListSync):
    def __init__(self, entries: Sequence[_Entry]) -> None:
        self._entries = entries
        self.calls: list[list[str]] = []

    async def sync_device_list(self, user_jids: Sequence[str]) -> Sequence[_Entry]:
        self.calls.append(list(user_jids))
        return self._entries


class _Failing(DeviceListSync):
    async def sync_device_list(self, user_jids: Sequence[str]) -> Sequence[_Entry]:
        raise OSError("socket closed")


def test_resolver_picks_me_lid_only_when_recipient_is_lid() -> None:
    resolver = create_device_fanout_resolver(
        signal_device_sync=_Sync([]),
        get_current_credentials=lambda: _Creds(
            me_jid="551100000000:1@s.whatsapp.net",
            me_lid="551100000000:1@lid",
        ),
        logger=_LOGGER,
    )
    assert (
        resolver.resolve_self_device_jid_for_recipient(
            "551199999999:2@lid",
            "551100000000:1@s.whatsapp.net",
            "551100000000:1@lid",
        )
        == "551100000000:1@lid"
    )
    assert (
        resolver.resolve_self_device_jid_for_recipient(
            "551199999999:2@s.whatsapp.net",
            "551100000000:1@s.whatsapp.net",
            "551100000000:1@lid",
        )
        == "551100000000:1@s.whatsapp.net"
    )


async def test_resolver_keeps_hosted_devices_in_direct_fanout() -> None:
    sync = _Sync(
        [
            _Entry(
                jid="6116570308623@lid",
                device_jids=[
                    "6116570308623:1@lid",
                    "6116570308623:99@hosted.lid",
                ],
            ),
            _Entry(
                jid="551100000000@lid",
                device_jids=["551100000000:1@lid", "551100000000:2@lid"],
            ),
        ]
    )
    resolver = create_device_fanout_resolver(
        signal_device_sync=sync,
        get_current_credentials=lambda: _Creds(
            me_jid="551100000000:1@s.whatsapp.net",
            me_lid="551100000000:1@lid",
        ),
        logger=_LOGGER,
    )
    fanout = await resolver.resolve_direct_fanout_device_jids(
        "6116570308623:1@lid", "551100000000:1@lid"
    )
    assert list(fanout) == [
        "6116570308623:1@lid",
        "6116570308623:99@hosted.lid",
        "551100000000:2@lid",
    ]


async def test_resolver_keeps_hosted_devices_in_group_fanout() -> None:
    sync = _Sync(
        [
            _Entry(
                jid="6116570308623@lid",
                device_jids=[
                    "6116570308623:1@lid",
                    "6116570308623:99@hosted.lid",
                ],
            ),
            _Entry(
                jid="551188888888@s.whatsapp.net",
                device_jids=[
                    "551188888888@s.whatsapp.net",
                    "551188888888:99@hosted",
                ],
            ),
        ]
    )
    resolver = create_device_fanout_resolver(
        signal_device_sync=sync,
        get_current_credentials=lambda: _Creds(me_jid="551100000000:1@s.whatsapp.net"),
        logger=_LOGGER,
    )
    fanout = await resolver.resolve_group_participant_device_jids(
        ["6116570308623@lid", "551188888888@s.whatsapp.net"]
    )
    assert list(fanout) == [
        "6116570308623:1@lid",
        "6116570308623:99@hosted.lid",
        "551188888888@s.whatsapp.net",
        "551188888888:99@hosted",
    ]


async def test_resolver_direct_fanout_falls_back_to_recipient() -> None:
    resolver = create_device_fanout_resolver(
        signal_device_sync=_Failing(),
        get_current_credentials=lambda: _Creds(me_jid="551100000000:1@s.whatsapp.net"),
        logger=_LOGGER,
    )
    fanout = await resolver.resolve_direct_fanout_device_jids(
        "551199999999@s.whatsapp.net", "551100000000@s.whatsapp.net"
    )
    assert list(fanout) == ["551199999999@s.whatsapp.net"]


async def test_resolver_peer_devices_excludes_self() -> None:
    sync = _Sync(
        [
            _Entry(
                jid="551100000000@s.whatsapp.net",
                device_jids=[
                    "551100000000:1@s.whatsapp.net",
                    "551100000000:2@s.whatsapp.net",
                ],
            )
        ]
    )
    resolver = create_device_fanout_resolver(
        signal_device_sync=sync,
        get_current_credentials=lambda: _Creds(me_jid="551100000000:1@s.whatsapp.net"),
        logger=_LOGGER,
    )
    peers = await resolver.resolve_own_peer_device_jids()
    assert list(peers) == ["551100000000:2@s.whatsapp.net"]
