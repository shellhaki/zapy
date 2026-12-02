"""Privacy IQ-result parsers (``src/client/events/privacy.ts``)."""

from __future__ import annotations

from dataclasses import dataclass, field

from zapy._client.events.username import normalize_username
from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._transport.node.helpers import (
    find_node_child,
    get_node_children,
    get_node_children_by_tag,
)
from zapy._transport.types import BinaryNode

# Mirrors ``WA_PRIVACY_TAGS`` in ``src/protocol/privacy.ts``. The shared
# protocol table lands with the protocol layer; these values are copied
# verbatim so event parsing stays wire-identical meanwhile.
_PRIVACY_TAGS = {"CATEGORY": "category", "LIST": "list", "USER": "user"}

# Server categories the library intentionally drops (region/product specific
# or not part of the modeled privacy surface).
_IGNORED_SERVER_CATEGORIES = frozenset(
    {
        "stickers",
        "dependentaccountmessages",
        "cover_photo",
        "dependent_account_calling",
        "groupcreation",
    }
)

# Mirrors ``WA_PRIVACY_CATEGORY_TO_SETTING`` in ``src/protocol/privacy.ts``.
_PRIVACY_CATEGORY_TO_SETTING = {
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

# Mirrors ``WA_PRIVACY_SETTING_VALUES`` in ``src/protocol/privacy.ts``.
_PRIVACY_SETTING_VALUES: dict[str, frozenset[str]] = {
    "readReceipts": frozenset({"all", "none"}),
    "lastSeen": frozenset({"all", "contacts", "contact_blacklist", "none"}),
    "online": frozenset({"all", "none", "match_last_seen"}),
    "profilePicture": frozenset({"all", "contacts", "contact_blacklist", "none"}),
    "about": frozenset({"all", "contacts", "contact_blacklist", "none"}),
    "groupAdd": frozenset({"all", "contacts", "contact_blacklist"}),
    "callAdd": frozenset({"all", "known", "contacts"}),
    "messages": frozenset({"all", "contacts"}),
    "defenseMode": frozenset({"off", "on_standard"}),
    "linkedProfiles": frozenset({"all", "contacts", "contact_blacklist", "none"}),
    "pix": frozenset({"all", "contacts", "contact_blacklist", "none"}),
}


@dataclass(frozen=True, slots=True)
class WaPrivacyListEntry:
    """One JID entry of a privacy list; ``username`` only when the server sent it."""

    jid: str
    username: str | None = None


@dataclass(frozen=True, slots=True)
class WaPrivacyDisallowedListResult:
    """Per-category deny-list (JIDs excluded from a ``contact_blacklist`` setting)."""

    jids: list[str] = field(default_factory=list)
    entries: list[WaPrivacyListEntry] = field(default_factory=list)
    dhash: str | None = None


@dataclass(frozen=True, slots=True)
class WaBlocklistResult:
    """Account-wide blocklist. The server always sends the full list, never a delta."""

    jids: list[str] = field(default_factory=list)
    entries: list[WaPrivacyListEntry] = field(default_factory=list)
    dhash: str | None = None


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
                username=normalize_username(username) if username is not None else None,
            )
        )
    return entries


def parse_privacy_settings(result: BinaryNode) -> dict[str, str]:
    """Parse the ``<privacy>`` payload of a privacy ``get`` IQ result."""
    privacy_node = find_node_child(result, WA_NODE_TAGS["PRIVACY"])
    if privacy_node is None:
        return {}
    settings: dict[str, str] = {}
    for node in get_node_children_by_tag(privacy_node, _PRIVACY_TAGS["CATEGORY"]):
        name = node.attrs.get("name")
        value = node.attrs.get("value")
        if not name or not value:
            continue
        if name in _IGNORED_SERVER_CATEGORIES:
            continue
        setting_name = _PRIVACY_CATEGORY_TO_SETTING.get(name)
        if setting_name is None:
            continue
        allowed = _PRIVACY_SETTING_VALUES.get(setting_name)
        if allowed is None or value not in allowed:
            continue
        settings[setting_name] = value
    return settings


def parse_privacy_category_dhash(result: BinaryNode, category: str) -> str | None:
    """Read the ``dhash`` the server echoes back on a privacy ``set`` result.

    It is a millisecond timestamp acting as the version stamp of that
    category's disallowed list, and is only present while the category sits
    on ``contact_blacklist``.
    """
    privacy_node = find_node_child(result, WA_NODE_TAGS["PRIVACY"])
    if privacy_node is None:
        return None
    for node in get_node_children_by_tag(privacy_node, _PRIVACY_TAGS["CATEGORY"]):
        if node.attrs.get("name") != category:
            continue
        return node.attrs.get("dhash")
    return None


def parse_disallowed_list_update(
    result: BinaryNode,
) -> WaPrivacyDisallowedListResult | None:
    """Parse the ``<privacy><list>`` payload of a disallowed-list ``get`` result.

    Returns ``None`` when the reply carries no ``<list>`` at all. The server
    omits it to mean "nothing to update" - either the category is not on
    ``contact_blacklist``, or the ``dhash`` the client sent still matches -
    which is different from an empty list.
    """
    privacy_node = find_node_child(result, WA_NODE_TAGS["PRIVACY"])
    if privacy_node is None:
        return None
    list_node = find_node_child(privacy_node, _PRIVACY_TAGS["LIST"])
    if list_node is None:
        return None
    entries = _parse_privacy_list_entries(
        get_node_children_by_tag(list_node, _PRIVACY_TAGS["USER"])
    )
    return WaPrivacyDisallowedListResult(
        jids=[entry.jid for entry in entries],
        entries=entries,
        dhash=list_node.attrs.get("dhash"),
    )


def parse_disallowed_list(result: BinaryNode) -> WaPrivacyDisallowedListResult:
    """Same read as ``parse_disallowed_list_update``, flattened to an empty list."""
    return parse_disallowed_list_update(result) or WaPrivacyDisallowedListResult()


def parse_blocklist(result: BinaryNode) -> WaBlocklistResult:
    """Parse the ``<list>`` payload of a blocklist ``get`` IQ result."""
    list_node = find_node_child(result, WA_NODE_TAGS["LIST"])
    if list_node is None:
        return WaBlocklistResult()
    entries = _parse_privacy_list_entries(get_node_children(list_node))
    return WaBlocklistResult(
        jids=[entry.jid for entry in entries],
        entries=entries,
        dhash=list_node.attrs.get("dhash"),
    )
