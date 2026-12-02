"""Business-profile node builders (mirrors ``builders/business.ts``).

TEMPORARY: the ``WA_BUSINESS_*`` tables below are verbatim copies of
``src/protocol/business.ts`` / ``src/protocol/notification.ts`` rows. They
move to ``zapy._protocol`` once that layer lands; the call-site shapes
already match the canonical ones.
"""

from __future__ import annotations

from dataclasses import dataclass

from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._transport.node.query import build_iq_node
from zapy._transport.types import BinaryNode

# Verbatim ``src/transport/node/builders/business.ts``.
WA_BUSINESS_PROFILE_VERSION: int = 116

# Verbatim ``src/protocol/business.ts``.
WA_BUSINESS_HOURS_MODES: dict[str, str] = {
    "OPEN_24H": "open_24h",
    "SPECIFIC_HOURS": "specific_hours",
    "APPOINTMENT_ONLY": "appointment_only",
}

# Verbatim ``src/protocol/notification.ts`` (business row).
WA_BUSINESS_NOTIFICATION_VERIFIED_NAME: str = "verified_name"


@dataclass(frozen=True, slots=True)
class WaBusinessHoursConfig:
    """One open day: mode plus minutes-from-midnight for ``specific_hours``."""

    day_of_week: str = ""
    mode: str = ""
    open_time: int | None = None
    close_time: int | None = None


@dataclass(frozen=True, slots=True)
class WaBusinessHours:
    """Weekly schedule: timezone plus one entry per open day."""

    config: tuple[WaBusinessHoursConfig, ...] = ()
    timezone: str | None = None


@dataclass(frozen=True, slots=True)
class WaBusinessWebsite:
    """One business website URL."""

    url: str = ""


@dataclass(frozen=True, slots=True)
class WaBusinessCategoryRef:
    """One business category reference by server id."""

    id: str = ""


@dataclass(frozen=True, slots=True)
class WaEditBusinessProfileInput:
    """Editable business profile body (closed days are omitted, not flagged)."""

    address: str | None = None
    description: str | None = None
    email: str | None = None
    websites: tuple[WaBusinessWebsite, ...] | None = None
    categories: tuple[WaBusinessCategoryRef, ...] | None = None
    business_hours: WaBusinessHours | None = None
    latitude: float | None = None
    longitude: float | None = None


def build_get_business_profile_iq(
    jids: list[str], version: int = WA_BUSINESS_PROFILE_VERSION
) -> BinaryNode:
    """Build the batched ``business_profile`` read IQ."""
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["BUSINESS"],
        [
            BinaryNode(
                tag="business_profile",
                attrs={"v": str(version)},
                content=[BinaryNode(tag="profile", attrs={"jid": jid}) for jid in jids],
            )
        ],
    )


def _build_business_hours_node(hours: WaBusinessHours) -> BinaryNode:
    valid_modes = frozenset(WA_BUSINESS_HOURS_MODES.values())
    config_nodes: list[BinaryNode] = []
    for entry in hours.config:
        if entry.mode not in valid_modes:
            raise ValueError(
                f"invalid business hours mode '{entry.mode}' (expected one of"
                f" {', '.join(sorted(valid_modes))};"
                " closed days must be omitted)"
            )
        attrs: dict[str, str] = {
            "day_of_week": entry.day_of_week,
            "mode": entry.mode,
        }
        if entry.mode == WA_BUSINESS_HOURS_MODES["SPECIFIC_HOURS"]:
            if entry.open_time is not None:
                attrs["open_time"] = str(entry.open_time)
            if entry.close_time is not None:
                attrs["close_time"] = str(entry.close_time)
        config_nodes.append(BinaryNode(tag="business_hours_config", attrs=attrs))
    hours_attrs: dict[str, str] = {}
    if hours.timezone:
        hours_attrs["timezone"] = hours.timezone
    return BinaryNode(tag="business_hours", attrs=hours_attrs, content=config_nodes)


def build_edit_business_profile_iq(input: WaEditBusinessProfileInput) -> BinaryNode:
    """Build the delta ``business_profile`` write IQ for the own profile."""
    children: list[BinaryNode] = []
    if input.address is not None:
        children.append(BinaryNode(tag="address", attrs={}, content=input.address))
    if input.description is not None:
        children.append(
            BinaryNode(tag="description", attrs={}, content=input.description)
        )
    if input.email is not None:
        children.append(BinaryNode(tag="email", attrs={}, content=input.email))
    if input.latitude is not None:
        children.append(
            BinaryNode(tag="latitude", attrs={}, content=str(input.latitude))
        )
    if input.longitude is not None:
        children.append(
            BinaryNode(tag="longitude", attrs={}, content=str(input.longitude))
        )
    if input.websites is not None:
        if len(input.websites) > 2:
            raise ValueError("business profile supports at most 2 websites")
        if len(input.websites) == 0:
            children.append(BinaryNode(tag="website", attrs={}))
        else:
            children.append(
                BinaryNode(tag="website", attrs={}, content=input.websites[0].url)
            )
            if len(input.websites) > 1:
                children.append(
                    BinaryNode(tag="website", attrs={}, content=input.websites[1].url)
                )
    if input.categories is not None:
        children.append(
            BinaryNode(
                tag="categories",
                attrs={},
                content=[
                    BinaryNode(tag="category", attrs={"id": cat.id})
                    for cat in input.categories
                ],
            )
        )
    if input.business_hours is not None:
        children.append(_build_business_hours_node(input.business_hours))
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["BUSINESS"],
        [
            BinaryNode(
                tag="business_profile",
                attrs={"v": "3", "mutation_type": "delta"},
                content=children,
            )
        ],
    )


def build_get_verified_name_iq(jid: str) -> BinaryNode:
    """Build the single-JID ``verified_name`` read IQ."""
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["BUSINESS"],
        [BinaryNode(tag=WA_BUSINESS_NOTIFICATION_VERIFIED_NAME, attrs={"jid": jid})],
    )


def build_get_business_usync_query_node() -> BinaryNode:
    """Build the ``<business><verified_name/>`` usync protocol node."""
    return BinaryNode(
        tag=WA_NODE_TAGS["BUSINESS"],
        attrs={},
        content=[BinaryNode(tag=WA_BUSINESS_NOTIFICATION_VERIFIED_NAME, attrs={})],
    )


@dataclass(frozen=True, slots=True)
class BuildCoverPhotoUpdateInput:
    """Cover-photo bind: server upload id, timestamp, and HMAC token."""

    op: str = "update"
    id: str = ""
    timestamp: str = ""
    token: str = ""


@dataclass(frozen=True, slots=True)
class BuildCoverPhotoDeleteInput:
    """Cover-photo unbind by the upload id returned from the update."""

    op: str = "delete"
    id: str = ""


def build_cover_photo_iq(
    input: BuildCoverPhotoUpdateInput | BuildCoverPhotoDeleteInput,
) -> BinaryNode:
    """Build the cover-photo update/delete IQ."""
    if isinstance(input, BuildCoverPhotoUpdateInput):
        attrs: dict[str, str] = {
            "op": "update",
            "id": input.id,
            "ts": input.timestamp,
            "token": input.token,
        }
    else:
        attrs = {"op": "delete", "id": input.id}
    return build_iq_node(
        WA_IQ_TYPES["SET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["BUSINESS"],
        [
            BinaryNode(
                tag="business_profile",
                attrs={"v": "3", "mutation_type": "delta"},
                content=[BinaryNode(tag="cover_photo", attrs=attrs)],
            )
        ],
    )


__all__ = [
    "BuildCoverPhotoDeleteInput",
    "BuildCoverPhotoUpdateInput",
    "WA_BUSINESS_HOURS_MODES",
    "WA_BUSINESS_NOTIFICATION_VERIFIED_NAME",
    "WA_BUSINESS_PROFILE_VERSION",
    "WaBusinessCategoryRef",
    "WaBusinessHours",
    "WaBusinessHoursConfig",
    "WaBusinessWebsite",
    "WaEditBusinessProfileInput",
    "build_cover_photo_iq",
    "build_edit_business_profile_iq",
    "build_get_business_profile_iq",
    "build_get_business_usync_query_node",
    "build_get_verified_name_iq",
]
