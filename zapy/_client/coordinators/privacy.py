"""Privacy coordinator (mirrors ``createPrivacyCoordinator``).

TEMPORARY (sibling layers not yet ported): the ``WA_PRIVACY_*`` constants,
the privacy event parsers, ``normalizeUsername`` and the JID helpers below
are verbatim ports of ``src/protocol/privacy.ts``,
``src/client/events/privacy.ts``, ``src/protocol/username.ts`` and the used
parts of ``src/protocol/jid.ts``. They move to ``zapy._protocol.*`` /
``zapy._client.events`` once those land; the call sites already match the
canonical shapes.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from zapy._infra.log import Logger
from zapy._message.messaging import PromiseDedup
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS
from zapy._signal.api.device_sync import SignalUserJidPair
from zapy._store.contracts.contact import WaContactStore
from zapy._transport.node.builders.privacy import (
    WaBlocklistTarget,
    WaPrivacyDisallowedListEntry,
    build_blocklist_block_iq,
    build_blocklist_unblock_iq,
    build_get_blocklist_iq,
    build_get_privacy_disallowed_list_iq,
    build_get_privacy_settings_iq,
    build_set_privacy_category_iq,
    build_set_privacy_disallowed_list_iq,
)
from zapy._transport.node.helpers import (
    find_node_child,
    get_node_children,
    get_node_children_by_tag,
)
from zapy._transport.node.query import (
    assert_iq_result,
    parse_iq_error,
)
from zapy._transport.types import BinaryNode
from zapy._util.primitives import to_error

# Verbatim ``src/protocol/defaults.ts``.
_PRIVACY_ACCOUNT_SYNC_DEBOUNCE_MS: int = 1_000
_HOST_DOMAIN: str = "s.whatsapp.net"

# Verbatim ``src/protocol/privacy.ts``.
_WA_PRIVACY_CATEGORIES: dict[str, str] = {
    "READ_RECEIPTS": "readreceipts",
    "LAST_SEEN": "last",
    "ONLINE": "online",
    "PROFILE_PICTURE": "profile",
    "ABOUT": "status",
    "GROUP_ADD": "groupadd",
    "CALL_ADD": "calladd",
    "MESSAGES": "messages",
    "DEFENSE_MODE": "defense",
    "LINKED_PROFILES": "linked_profiles",
    "PIX": "pix",
}
_WA_PRIVACY_CATEGORY_TO_SETTING: dict[str, str] = {
    "readreceipts": "readReceipts",
    "last": "lastSeen",
    "online": "online",
    "profile": "profilePicture",
    "status": "about",
    "groupadd": "groupAdd",
    "calladd": "callAdd",
    "messages": "messages",
    "defense": "defenseMode",
    "linked_profiles": "linkedProfiles",
    "pix": "pix",
}
_WA_PRIVACY_SETTING_TO_CATEGORY: dict[str, str] = {
    value: key for key, value in _WA_PRIVACY_CATEGORY_TO_SETTING.items()
}
_VISIBILITY_VALUES: tuple[str, ...] = ("all", "contacts", "contact_blacklist", "none")
_WA_PRIVACY_SETTING_VALUES: dict[str, tuple[str, ...]] = {
    "readReceipts": ("all", "none"),
    "lastSeen": _VISIBILITY_VALUES,
    "online": ("all", "none", "match_last_seen"),
    "profilePicture": _VISIBILITY_VALUES,
    "about": _VISIBILITY_VALUES,
    "groupAdd": ("all", "contacts", "contact_blacklist"),
    "callAdd": ("all", "known", "contacts"),
    "messages": ("all", "contacts"),
    "defenseMode": ("off", "on_standard"),
    "linkedProfiles": _VISIBILITY_VALUES,
    "pix": _VISIBILITY_VALUES,
}
_WA_PRIVACY_ACCOUNT_SYNC_DISALLOWED_LISTS: tuple[str, ...] = (
    "about",
    "groupAdd",
    "lastSeen",
    "profilePicture",
)
_WA_PRIVACY_TAGS: dict[str, str] = {
    "CATEGORY": "category",
    "LIST": "list",
    "USER": "user",
}
_WA_PRIVACY_LIST_ACTIONS: dict[str, str] = {"ADD": "add", "REMOVE": "remove"}
_WA_PRIVACY_DHASH_NONE: str = "none"
_IGNORED_SERVER_CATEGORIES: frozenset[str] = frozenset(
    {
        "stickers",
        "dependentaccountmessages",
        "cover_photo",
        "dependent_account_calling",
        "groupcreation",
    }
)

_LID_SERVER: str = "lid"
_USER_SERVER: str = "s.whatsapp.net"

_ACCOUNT_SYNC_REFRESH_KEY: str = "account-sync"


def _is_jid_type(jid: str, server: str) -> bool:
    at_index = len(jid) - len(server) - 1
    if at_index < 1 or jid[at_index] != "@" or not jid.endswith(server):
        return False
    return "@" not in jid[:at_index]


def _is_lid_jid(jid: str) -> bool:
    """Whether the JID lives on the `@lid` server."""
    return _is_jid_type(jid, _LID_SERVER)


def _is_user_jid(jid: str) -> bool:
    """Whether the JID lives on the `@s.whatsapp.net` server."""
    return _is_jid_type(jid, _USER_SERVER)


def _normalize_recipient_jid(to: str) -> str:
    """Normalize a user-supplied recipient into a canonical JID."""
    text = to.strip()
    if not text:
        raise ValueError("recipient cannot be empty")
    has_dash = False
    for char in text:
        if char == "@":
            return text
        if char == "-":
            has_dash = True
    digits = "".join(char for char in text if char.isdigit())
    if has_dash:
        return f"{text}@g.us"
    if not digits:
        raise ValueError(f"invalid recipient: {to}")
    return f"{digits}@{_USER_SERVER}"


def _normalize_username(username: str) -> str:
    """Strip the display-only `@` prefix of a username handle."""
    return username[1:] if username.startswith("@") else username


@dataclass(frozen=True, slots=True)
class WaPrivacyListEntry:
    """One deny/blocklist member; ``username`` set only when server-identified."""

    jid: str
    username: str | None = None


@dataclass(frozen=True, slots=True)
class WaPrivacyListResult:
    """Membership snapshot of a disallowed list or the blocklist."""

    jids: list[str] = field(default_factory=list)
    entries: list[WaPrivacyListEntry] = field(default_factory=list)
    dhash: str | None = None


@dataclass(frozen=True, slots=True)
class WaPrivacyDisallowedListUpdate(WaPrivacyListResult):
    """A disallowed list the server reported as changed, tagged with its setting."""

    setting: str = ""


@dataclass(frozen=True, slots=True)
class WaPrivacyAccountSyncResult:
    """Full category set plus the disallowed lists the server reported changed."""

    settings: dict[str, str] = field(default_factory=dict)
    disallowed_lists: list[WaPrivacyDisallowedListUpdate] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class WaPrivacyDisallowedListInput:
    """JIDs to add to / remove from a category's disallowed list."""

    add: tuple[str, ...] | list[str] | None = None
    remove: tuple[str, ...] | list[str] | None = None


def _parse_privacy_list_entries(nodes: list[BinaryNode]) -> list[WaPrivacyListEntry]:
    entries: list[WaPrivacyListEntry] = []
    for node in nodes:
        jid = node.attrs.get("jid")
        if not jid:
            continue
        username = node.attrs.get("username")
        entries.append(
            WaPrivacyListEntry(
                jid=jid,
                username=_normalize_username(username)
                if username is not None
                else None,
            )
        )
    return entries


def _to_jids(entries: list[WaPrivacyListEntry]) -> list[str]:
    return [entry.jid for entry in entries]


def parse_privacy_settings(result: BinaryNode) -> dict[str, str]:
    """Parse the `<privacy>` payload of a privacy `get` IQ result."""
    privacy_node = find_node_child(result, WA_NODE_TAGS["PRIVACY"])
    if privacy_node is None:
        return {}
    settings: dict[str, str] = {}
    for node in get_node_children_by_tag(privacy_node, _WA_PRIVACY_TAGS["CATEGORY"]):
        name = node.attrs.get("name")
        value = node.attrs.get("value")
        if not name or not value:
            continue
        if name in _IGNORED_SERVER_CATEGORIES:
            continue
        setting_name = _WA_PRIVACY_CATEGORY_TO_SETTING.get(name)
        if setting_name is None:
            continue
        allowed = _WA_PRIVACY_SETTING_VALUES.get(setting_name)
        if allowed is None or value not in allowed:
            continue
        settings[setting_name] = value
    return settings


def parse_privacy_category_dhash(result: BinaryNode, category: str) -> str | None:
    """Read the `dhash` the server echoes back on a privacy `set` result."""
    privacy_node = find_node_child(result, WA_NODE_TAGS["PRIVACY"])
    if privacy_node is None:
        return None
    for node in get_node_children_by_tag(privacy_node, _WA_PRIVACY_TAGS["CATEGORY"]):
        if node.attrs.get("name") != category:
            continue
        return node.attrs.get("dhash")
    return None


def parse_disallowed_list_update(result: BinaryNode) -> WaPrivacyListResult | None:
    """Parse the `<privacy><list>` payload; `None` when the reply carries none."""
    privacy_node = find_node_child(result, WA_NODE_TAGS["PRIVACY"])
    if privacy_node is None:
        return None
    list_node = find_node_child(privacy_node, _WA_PRIVACY_TAGS["LIST"])
    if list_node is None:
        return None
    entries = _parse_privacy_list_entries(
        get_node_children_by_tag(list_node, _WA_PRIVACY_TAGS["USER"])
    )
    return WaPrivacyListResult(
        jids=_to_jids(entries), entries=entries, dhash=list_node.attrs.get("dhash")
    )


def parse_disallowed_list(result: BinaryNode) -> WaPrivacyListResult:
    """Parse a disallowed-list `get` result, flattening "nothing to update"."""
    return parse_disallowed_list_update(result) or WaPrivacyListResult()


def parse_blocklist(result: BinaryNode) -> WaPrivacyListResult:
    """Parse the `<list>` payload of a blocklist `get` IQ result."""
    list_node = find_node_child(result, WA_NODE_TAGS["LIST"])
    if list_node is None:
        return WaPrivacyListResult()
    entries = _parse_privacy_list_entries(get_node_children(list_node))
    return WaPrivacyListResult(
        jids=_to_jids(entries), entries=entries, dhash=list_node.attrs.get("dhash")
    )


def _is_stale_dhash_result(node: BinaryNode) -> bool:
    """Whether `node` is a non-result IQ whose error means "stale dhash" (409)."""
    if (
        node.tag != WA_NODE_TAGS["IQ"]
        or node.attrs.get("type") == WA_IQ_TYPES["RESULT"]
    ):
        return False
    error = parse_iq_error(node)
    return error.get("numericCode") == 409 or error.get("code") == "409"


class WaPrivacyCoordinator:
    """Coordinates privacy categories, disallowed lists, and the blocklist."""

    def __init__(
        self,
        *,
        logger: Logger,
        query_with_context: Callable[..., Awaitable[BinaryNode]],
        resolve_user_jid_pair: Callable[[str], Awaitable[SignalUserJidPair]],
        get_self_lid: Callable[[], str | None],
        emit_privacy: Callable[[WaPrivacyAccountSyncResult], None],
        contact_store: WaContactStore,
        is_username_privacy_list_identifier_enabled: Callable[[], bool],
    ) -> None:
        self._logger = logger
        self._query_with_context = query_with_context
        self._resolve_user_jid_pair = resolve_user_jid_pair
        self._get_self_lid = get_self_lid
        self._emit_privacy = emit_privacy
        self._contact_store = contact_store
        self._is_username_privacy_list_identifier_enabled = (
            is_username_privacy_list_identifier_enabled
        )
        self._refresh_timer: asyncio.TimerHandle | None = None
        self._refresh_stopped = False
        self._active_refresh: asyncio.Task[WaPrivacyAccountSyncResult] | None = None
        self._refresh_dedup = PromiseDedup()

    async def get_privacy_settings(self) -> dict[str, str]:
        """Fetch the current value of every privacy category."""
        node = build_get_privacy_settings_iq()
        result = await self._query_with_context("privacy.getSettings", node)
        assert_iq_result(result, "privacy.getSettings")
        return parse_privacy_settings(result)

    async def set_privacy_setting(self, setting: str, value: str) -> str | None:
        """Update one privacy category; return the echoed `dhash`, if any."""
        category = _WA_PRIVACY_SETTING_TO_CATEGORY[setting]
        node = build_set_privacy_category_iq(category, value)
        result = await self._query_with_context(
            "privacy.setSetting", node, None, {"category": category, "value": value}
        )
        assert_iq_result(result, "privacy.setSetting")
        return parse_privacy_category_dhash(result, category)

    async def get_disallowed_list(self, setting: str) -> WaPrivacyListResult:
        """Fetch the per-category disallowed list for ``setting``."""
        return await self._read_disallowed_list(
            _WA_PRIVACY_SETTING_TO_CATEGORY[setting]
        )

    async def set_disallowed_list(
        self, setting: str, entry_input: WaPrivacyDisallowedListInput
    ) -> str | None:
        """Add/remove JIDs on a category's disallowed list; return the new `dhash`."""
        category = _WA_PRIVACY_SETTING_TO_CATEGORY[setting]
        entries = await self._resolve_disallowed_list_entries(entry_input)
        current = await self._read_disallowed_list(category)
        result = await self._write_disallowed_list(category, entries, current.dhash)
        if _is_stale_dhash_result(result):
            refreshed = await self._read_disallowed_list(category)
            result = await self._write_disallowed_list(
                category, entries, refreshed.dhash
            )
        assert_iq_result(result, "privacy.setDisallowedList")
        return parse_privacy_category_dhash(result, category)

    async def refresh_from_account_sync(self) -> WaPrivacyAccountSyncResult:
        """Refetch everything an account-sync privacy update covers (deduped)."""
        return await self._deduped_refresh()

    def schedule_account_sync_refresh(self) -> None:
        """Queue a debounced account-sync refresh, restarting the quiet window."""
        self._refresh_stopped = False
        if self._refresh_timer is not None:
            self._refresh_timer.cancel()
        loop = asyncio.get_running_loop()

        def _fire() -> None:
            self._refresh_timer = None
            asyncio.get_running_loop().create_task(self._follow_up_refresh_guarded())

        self._refresh_timer = loop.call_later(
            _PRIVACY_ACCOUNT_SYNC_DEBOUNCE_MS / 1_000, _fire
        )

    def stop_account_sync_refresh(self) -> None:
        """Drop a queued refresh; one already in flight still runs to completion."""
        self._refresh_stopped = True
        if self._refresh_timer is not None:
            self._refresh_timer.cancel()
            self._refresh_timer = None

    async def get_blocklist(self) -> WaPrivacyListResult:
        """Return the current account-wide blocklist."""
        node = build_get_blocklist_iq()
        result = await self._query_with_context("privacy.getBlocklist", node)
        assert_iq_result(result, "privacy.getBlocklist")
        return parse_blocklist(result)

    async def block_user(self, jid: str) -> None:
        """Block a user (account-wide blocklist)."""
        target = await self._with_contact_identifiers(
            await self._resolve_blocklist_target(jid)
        )
        node = build_blocklist_block_iq(target)
        result = await self._query_with_context(
            "privacy.blockUser",
            node,
            None,
            {"jid": target.lid_jid if target.lid_jid is not None else target.pn_jid},
        )
        assert_iq_result(result, "privacy.blockUser")

    async def unblock_user(self, jid: str) -> None:
        """Remove a user from the blocklist."""
        target = await self._resolve_blocklist_target(jid)
        unblock_jid = target.lid_jid if target.lid_jid is not None else target.pn_jid
        if unblock_jid is None:
            raise ValueError("blocklist unblock target has no addressable jid")
        node = build_blocklist_unblock_iq(unblock_jid)
        result = await self._query_with_context(
            "privacy.unblockUser", node, None, {"jid": unblock_jid}
        )
        assert_iq_result(result, "privacy.unblockUser")

    def _uses_lid_addressing(self) -> bool:
        return self._get_self_lid() is not None

    async def _query_disallowed_list(self, category: str) -> BinaryNode:
        node = build_get_privacy_disallowed_list_iq(
            category, self._uses_lid_addressing()
        )
        return await self._query_with_context(
            "privacy.getDisallowedList", node, None, {"category": category}
        )

    async def _read_disallowed_list(self, category: str) -> WaPrivacyListResult:
        result = await self._query_disallowed_list(category)
        assert_iq_result(result, "privacy.getDisallowedList")
        return parse_disallowed_list(result)

    async def _write_disallowed_list(
        self,
        category: str,
        entries: list[WaPrivacyDisallowedListEntry],
        dhash: str | None,
    ) -> BinaryNode:
        node = build_set_privacy_disallowed_list_iq(
            category, entries, dhash, self._uses_lid_addressing()
        )
        return await self._query_with_context(
            "privacy.setDisallowedList",
            node,
            None,
            {"category": category, "entries": len(entries)},
        )

    async def _run_account_sync_refresh(self) -> WaPrivacyAccountSyncResult:
        settings_node = await self._query_with_context(
            "privacy.getSettings", build_get_privacy_settings_iq()
        )
        assert_iq_result(settings_node, "privacy.getSettings")
        list_nodes = await asyncio.gather(
            *(
                self._query_disallowed_list(_WA_PRIVACY_SETTING_TO_CATEGORY[setting])
                for setting in _WA_PRIVACY_ACCOUNT_SYNC_DISALLOWED_LISTS
            )
        )
        disallowed_lists: list[WaPrivacyDisallowedListUpdate] = []
        for setting, node in zip(_WA_PRIVACY_ACCOUNT_SYNC_DISALLOWED_LISTS, list_nodes):
            update = parse_disallowed_list_update(node)
            if update is not None:
                disallowed_lists.append(
                    WaPrivacyDisallowedListUpdate(
                        jids=update.jids,
                        entries=update.entries,
                        dhash=update.dhash,
                        setting=setting,
                    )
                )
        result = WaPrivacyAccountSyncResult(
            settings=parse_privacy_settings(settings_node),
            disallowed_lists=disallowed_lists,
        )
        self._emit_privacy(result)
        return result

    async def _deduped_refresh(self) -> WaPrivacyAccountSyncResult:
        task: asyncio.Task[WaPrivacyAccountSyncResult] = (
            asyncio.get_running_loop().create_task(
                self._refresh_dedup.run(
                    _ACCOUNT_SYNC_REFRESH_KEY, self._run_account_sync_refresh
                )
            )
        )
        self._active_refresh = task
        return await task

    async def _follow_up_refresh_guarded(self) -> None:
        try:
            await self._follow_up_refresh()
        except Exception as error:
            normalized = to_error(error)
            message = str(normalized.args[0]) if normalized.args else ""
            self._logger.warn(
                "account_sync privacy refresh failed", {"message": message}
            )

    async def _follow_up_refresh(self) -> None:
        if self._refresh_stopped:
            return
        active = self._active_refresh
        if active is not None:
            try:
                await asyncio.shield(active)
            except Exception:
                pass
        if self._refresh_stopped:
            return
        await self._deduped_refresh()

    async def _resolve_blocklist_target(self, jid: str) -> WaBlocklistTarget:
        normalized = _normalize_recipient_jid(jid)
        if not _is_lid_jid(normalized) and not _is_user_jid(normalized):
            raise ValueError(f"blocklist target must be a user jid: {jid}")
        pair = await self._resolve_user_jid_pair(normalized)
        if pair.lid_jid is not None:
            return WaBlocklistTarget(lid_jid=pair.lid_jid, pn_jid=pair.pn_jid)
        return WaBlocklistTarget(lid_jid=None, pn_jid=pair.pn_jid or normalized)

    async def _with_contact_identifiers(
        self, target: WaBlocklistTarget
    ) -> WaBlocklistTarget:
        if target.lid_jid is None:
            return target
        try:
            contact = await self._contact_store.get_by_jid(target.lid_jid)
            return WaBlocklistTarget(
                lid_jid=target.lid_jid,
                pn_jid=target.pn_jid,
                username=contact.username if contact is not None else None,
                display_name=contact.display_name if contact is not None else None,
            )
        except Exception as error:
            normalized = to_error(error)
            message = str(normalized.args[0]) if normalized.args else ""
            self._logger.debug(
                "contact identifier lookup failed",
                {"jid": target.lid_jid, "message": message},
            )
            return target

    async def _resolve_disallowed_list_entries(
        self, entry_input: WaPrivacyDisallowedListInput
    ) -> list[WaPrivacyDisallowedListEntry]:
        entries: list[WaPrivacyDisallowedListEntry] = []
        username_allowed = self._is_username_privacy_list_identifier_enabled()
        add_action = "add"
        remove_action = "remove"
        for action, jids in (
            (add_action, entry_input.add or []),
            (remove_action, entry_input.remove or []),
        ):
            for jid in jids:
                resolved = await self._resolve_blocklist_target(jid)
                target = (
                    await self._with_contact_identifiers(resolved)
                    if username_allowed
                    else resolved
                )
                entries.append(
                    WaPrivacyDisallowedListEntry(
                        action=action,
                        lid_jid=target.lid_jid,
                        pn_jid=target.pn_jid,
                        username=target.username,
                    )
                )
        if not entries:
            raise ValueError("setDisallowedList requires at least one add/remove entry")
        return entries


def create_privacy_coordinator(
    *,
    logger: Logger,
    query_with_context: Callable[..., Awaitable[BinaryNode]],
    resolve_user_jid_pair: Callable[[str], Awaitable[SignalUserJidPair]],
    get_self_lid: Callable[[], str | None],
    emit_privacy: Callable[[WaPrivacyAccountSyncResult], None],
    contact_store: WaContactStore,
    is_username_privacy_list_identifier_enabled: Callable[[], bool],
) -> WaPrivacyCoordinator:
    """Build a {@link WaPrivacyCoordinator} backed by the given IQ query function."""
    return WaPrivacyCoordinator(
        logger=logger,
        query_with_context=query_with_context,
        resolve_user_jid_pair=resolve_user_jid_pair,
        get_self_lid=get_self_lid,
        emit_privacy=emit_privacy,
        contact_store=contact_store,
        is_username_privacy_list_identifier_enabled=is_username_privacy_list_identifier_enabled,
    )


__all__ = [
    "WaPrivacyAccountSyncResult",
    "WaPrivacyCoordinator",
    "WaPrivacyDisallowedListInput",
    "WaPrivacyDisallowedListUpdate",
    "WaPrivacyListEntry",
    "WaPrivacyListResult",
    "create_privacy_coordinator",
    "parse_blocklist",
    "parse_disallowed_list",
    "parse_disallowed_list_update",
    "parse_privacy_category_dhash",
    "parse_privacy_settings",
]
