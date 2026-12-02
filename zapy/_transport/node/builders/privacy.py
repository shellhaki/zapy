"""Privacy-settings node builders (mirrors ``builders/privacy.ts``).

TEMPORARY: the ``WA_PRIVACY_*`` tables below are verbatim copies of
``src/protocol/privacy.ts`` rows used here. They move to ``zapy._protocol``
once that layer lands; the call-site shapes already match the canonical ones.
"""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode

# Verbatim ``src/protocol/message.ts`` (addressing mode used by privacy).
WA_ADDRESSING_MODE_LID: str = "lid"

# Verbatim ``src/protocol/privacy.ts`` (subset used by these builders).
WA_PRIVACY_VALUES_CONTACT_BLACKLIST: str = "contact_blacklist"
WA_PRIVACY_TAGS: dict[str, str] = {
    "CATEGORY": "category",
    "LIST": "list",
    "USER": "user",
}
WA_PRIVACY_LIST_ACTIONS: dict[str, str] = {"ADD": "add", "REMOVE": "remove"}

# Placeholder sent as ``dhash`` when the client holds no version stamp.
WA_PRIVACY_DHASH_NONE: str = "none"


def _privacy_envelope_attrs(lid_addressing: bool) -> dict[str, str]:
    if lid_addressing:
        return {"addressing_mode": WA_ADDRESSING_MODE_LID}
    return {}


def build_get_privacy_settings_iq() -> BinaryNode:
    """Build the full privacy-settings read IQ."""
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["PRIVACY"],
        [BinaryNode(tag=WA_NODE_TAGS["PRIVACY"], attrs={})],
    )


def build_set_privacy_category_iq(category: str, value: str) -> BinaryNode:
    """Build the single-category privacy value write IQ."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["PRIVACY"],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["PRIVACY"],
                attrs={},
                content=[
                    BinaryNode(
                        tag=WA_PRIVACY_TAGS["CATEGORY"],
                        attrs={"name": category, "value": value},
                    )
                ],
            )
        ],
    )


def build_get_privacy_disallowed_list_iq(
    category: str, lid_addressing: bool
) -> BinaryNode:
    """Build the disallowed-list read IQ for one category."""
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["PRIVACY"],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["PRIVACY"],
                attrs=_privacy_envelope_attrs(lid_addressing),
                content=[
                    BinaryNode(
                        tag=WA_PRIVACY_TAGS["LIST"],
                        attrs={
                            "name": category,
                            "value": WA_PRIVACY_VALUES_CONTACT_BLACKLIST,
                        },
                    )
                ],
            )
        ],
    )


@dataclass(frozen=True, slots=True)
class WaPrivacyDisallowedListEntry:
    """One disallowed-list mutation entry in both addressing forms."""

    action: str = ""
    lid_jid: str | None = None
    pn_jid: str | None = None
    username: str | None = None


def _disallowed_list_user_attrs(
    entry: WaPrivacyDisallowedListEntry, lid_addressing: bool
) -> dict[str, str]:
    if lid_addressing and entry.lid_jid is not None:
        if entry.username:
            return {
                "action": entry.action,
                "jid": entry.lid_jid,
                "username": entry.username,
            }
        return (
            {"action": entry.action, "jid": entry.lid_jid, "pn_jid": entry.pn_jid}
            if entry.pn_jid is not None
            else {"action": entry.action, "jid": entry.lid_jid}
        )
    jid = entry.pn_jid if entry.pn_jid is not None else entry.lid_jid
    if jid is None:
        raise ValueError("privacy disallowed-list entry has no addressable jid")
    return {"action": entry.action, "jid": jid}


def build_set_privacy_disallowed_list_iq(
    category: str,
    entries: list[WaPrivacyDisallowedListEntry],
    dhash: str | None,
    lid_addressing: bool,
) -> BinaryNode:
    """Build the disallowed-list write IQ (category value plus entries)."""
    users = [
        BinaryNode(
            tag=WA_PRIVACY_TAGS["USER"],
            attrs=_disallowed_list_user_attrs(entry, lid_addressing),
        )
        for entry in entries
    ]
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["PRIVACY"],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["PRIVACY"],
                attrs=_privacy_envelope_attrs(lid_addressing),
                content=[
                    BinaryNode(
                        tag=WA_PRIVACY_TAGS["CATEGORY"],
                        attrs={
                            "name": category,
                            "value": WA_PRIVACY_VALUES_CONTACT_BLACKLIST,
                            "dhash": dhash
                            if dhash is not None
                            else WA_PRIVACY_DHASH_NONE,
                        },
                        content=users,
                    )
                ],
            )
        ],
    )


def build_get_blocklist_iq() -> BinaryNode:
    """Build the blocklist read IQ."""
    return build_iq_node(
        WA_IQ_TYPES["GET"], _defaults.HOST_DOMAIN, WA_XMLNS["BLOCKLIST"]
    )


@dataclass(frozen=True, slots=True)
class WaBlocklistTarget:
    """Block target in both addressing forms (at least one side present)."""

    lid_jid: str | None = None
    pn_jid: str | None = None
    username: str | None = None
    display_name: str | None = None


def _blocklist_identifier_attrs(target: WaBlocklistTarget) -> dict[str, str]:
    pn_jid = target.pn_jid
    username = target.username
    display_name = target.display_name
    if pn_jid and username:
        return {"pn_jid": pn_jid} if display_name else {"username": username}
    if username:
        return {"username": username}
    if pn_jid:
        return {"pn_jid": pn_jid}
    if display_name:
        return {"display_name": display_name}
    return {"unknown_identifier": "true"}


def build_blocklist_block_iq(target: WaBlocklistTarget) -> BinaryNode:
    """Build the blocklist ``block`` IQ for one target."""
    if target.lid_jid is not None:
        attrs: dict[str, str] = {
            "action": "block",
            "jid": target.lid_jid,
            **_blocklist_identifier_attrs(target),
        }
    else:
        if target.pn_jid is None:
            raise ValueError("blocklist block target has no addressable jid")
        attrs = {"action": "block", "jid": target.pn_jid}
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["BLOCKLIST"],
        [BinaryNode(tag="item", attrs=attrs)],
    )


def build_blocklist_unblock_iq(jid: str) -> BinaryNode:
    """Build the blocklist ``unblock`` IQ (LID JID when migrated)."""
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["BLOCKLIST"],
        [BinaryNode(tag="item", attrs={"jid": jid, "action": "unblock"})],
    )


__all__ = [
    "WA_PRIVACY_DHASH_NONE",
    "WA_PRIVACY_LIST_ACTIONS",
    "WA_PRIVACY_TAGS",
    "WA_PRIVACY_VALUES_CONTACT_BLACKLIST",
    "WaBlocklistTarget",
    "WaPrivacyDisallowedListEntry",
    "build_blocklist_block_iq",
    "build_blocklist_unblock_iq",
    "build_get_blocklist_iq",
    "build_get_privacy_disallowed_list_iq",
    "build_get_privacy_settings_iq",
    "build_set_privacy_category_iq",
    "build_set_privacy_disallowed_list_iq",
]
