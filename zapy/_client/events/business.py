"""Business notification parser (``src/client/events/business.ts``)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from zapy._proto import WAProto_pb2
from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._protocol.notification import WA_NOTIFICATION_TYPES
from zapy._transport.node.helpers import (
    find_node_child,
    get_node_bytes_content,
    get_node_children,
    get_node_children_by_tag,
    get_node_text_content,
)
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int

if TYPE_CHECKING:
    from zapy._client.events.incoming import WaIncomingUnhandledStanzaEvent

# Mirrors ``WA_BUSINESS_NOTIFICATION_TAGS`` in ``src/protocol/notification.ts``.
_BIZ_TAGS = {
    "VERIFIED_NAME": "verified_name",
    "REMOVE": "remove",
    "PROFILE": "profile",
    "PRODUCT_CATALOG": "product_catalog",
    "SUBSCRIPTIONS": "subscriptions",
    "FEATURE_FLAGS": "feature_flags",
}

_VN_ISSUER_API = "ent:wa"
_VN_ISSUER_SMB = "smb:wa"


@dataclass(frozen=True, slots=True)
class WaBusinessCategory:
    """One business category entry."""

    id: str
    name: str


@dataclass(frozen=True, slots=True)
class WaBusinessHoursEntry:
    """One day's opening-hours config."""

    day_of_week: str
    mode: str
    open_time: int | None = None
    close_time: int | None = None


@dataclass(frozen=True, slots=True)
class WaBusinessHours:
    """Timezone plus per-day opening-hours config."""

    timezone: str | None = None
    config: list[WaBusinessHoursEntry] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class WaBusinessWebsite:
    """One business website URL."""

    url: str


@dataclass(frozen=True, slots=True)
class WaBusinessProfileResult:
    """Decoded ``<profile>`` business payload."""

    jid: str
    tag: str | None = None
    description: str | None = None
    address: str | None = None
    email: str | None = None
    websites: list[WaBusinessWebsite] | None = None
    categories: list[WaBusinessCategory] | None = None
    business_hours: WaBusinessHours | None = None
    latitude: float | None = None
    longitude: float | None = None
    profile_options: dict[str, str] | None = None


@dataclass(frozen=True, slots=True)
class WaVerifiedNamePrivacyMode:
    """Privacy-mode counters attached to a verified-name update."""

    actual_actors: int
    host_storage: int
    privacy_mode_ts: int


@dataclass(frozen=True, slots=True)
class WaVerifiedNameResult:
    """Decoded ``<verified_name>`` payload."""

    is_api: bool = False
    is_smb: bool = False
    name: str | None = None
    level: str | None = None
    serial: str | None = None
    privacy_mode: WaVerifiedNamePrivacyMode | None = None


@dataclass(frozen=True, slots=True)
class WaBusinessCollectionUpdate:
    """One product-collection status update."""

    id: str
    review_status: str | None = None
    reject_reason: str | None = None
    commerce_url: str | None = None


@dataclass(frozen=True, slots=True)
class WaBusinessSubscription:
    """One business subscription entry."""

    id: str
    status: str
    tier: int | None = None
    source: str | None = None
    start_time: int | None = None
    creation_time: int | None = None
    expiration_date: int | None = None


@dataclass(frozen=True, slots=True)
class WaBusinessFeatureFlag:
    """One business feature flag entry."""

    name: str
    enabled: bool = False
    expiration_time: int | None = None
    limit: int | None = None


@dataclass(frozen=True, slots=True)
class WaBusinessEvent:
    """A typed business notification plus the raw stanza."""

    raw_node: BinaryNode
    stanza_id: str | None
    chat_jid: str | None
    stanza_type: str | None
    offline: bool
    action: str
    timestamp_seconds: int | None = None
    biz_jid: str | None = None
    biz_hash: str | None = None
    verified_name: WaVerifiedNameResult | None = None
    product_ids: list[str] | None = None
    collections: list[WaBusinessCollectionUpdate] | None = None
    subscriptions: list[WaBusinessSubscription] | None = None
    feature_flags: list[WaBusinessFeatureFlag] | None = None


@dataclass(frozen=True, slots=True)
class WaParseBusinessNotificationResult:
    """Outcome of ``parse_business_notification_events``."""

    events: list[WaBusinessEvent]
    unhandled: list[WaIncomingUnhandledStanzaEvent]


def _parse_certificate_content(content_bytes: bytes) -> dict[str, Any] | None:
    try:
        cert = WAProto_pb2.VerifiedNameCertificate()
        cert.ParseFromString(content_bytes)
        if not cert.details:
            return None
        details = WAProto_pb2.VerifiedNameCertificate.Details()
        details.ParseFromString(cert.details)
        return {
            "name": details.verifiedName if details.verifiedName else None,
            "serial": str(details.serial),
            "is_api": details.issuer == _VN_ISSUER_API,
            "is_smb": details.issuer == _VN_ISSUER_SMB,
        }
    except Exception:
        return None


def parse_verified_name_node(node: BinaryNode) -> WaVerifiedNameResult | None:
    """Parse a ``<verified_name>`` child; ``None`` when the tag does not match."""
    if node.tag != _BIZ_TAGS["VERIFIED_NAME"]:
        return None
    content_bytes = get_node_bytes_content(node)
    cert_data = (
        _parse_certificate_content(content_bytes) if content_bytes is not None else None
    )
    privacy_mode: WaVerifiedNamePrivacyMode | None = None
    actual_actors = node.attrs.get("actual_actors")
    host_storage = node.attrs.get("host_storage")
    privacy_mode_ts = node.attrs.get("privacy_mode_ts")
    if (
        actual_actors is not None
        and host_storage is not None
        and privacy_mode_ts is not None
    ):
        privacy_mode = WaVerifiedNamePrivacyMode(
            actual_actors=int(actual_actors),
            host_storage=int(host_storage),
            privacy_mode_ts=int(privacy_mode_ts),
        )
    is_api = bool(cert_data and cert_data["is_api"])
    is_smb = bool(cert_data and cert_data["is_smb"])
    name = cert_data["name"] if cert_data else None
    serial: str | None = node.attrs.get("serial")
    if serial is None and cert_data is not None:
        serial = cert_data["serial"]
    return WaVerifiedNameResult(
        name=name,
        level=node.attrs.get("verified_level"),
        serial=serial,
        is_api=is_api,
        is_smb=is_smb,
        privacy_mode=privacy_mode,
    )


def _parse_business_categories(node: BinaryNode) -> list[WaBusinessCategory]:
    categories: list[WaBusinessCategory] = []
    for child in get_node_children(node):
        if child.tag != "category":
            continue
        category_id = child.attrs.get("id")
        if not category_id:
            continue
        categories.append(
            WaBusinessCategory(id=category_id, name=get_node_text_content(child) or "")
        )
    return categories


def _parse_business_hours_node(node: BinaryNode) -> WaBusinessHours:
    config: list[WaBusinessHoursEntry] = []
    for child in get_node_children(node):
        if child.tag != "business_hours_config":
            continue
        day_of_week = child.attrs.get("day_of_week")
        mode = child.attrs.get("mode")
        if not day_of_week or not mode:
            continue
        open_time = child.attrs.get("open_time")
        close_time = child.attrs.get("close_time")
        config.append(
            WaBusinessHoursEntry(
                day_of_week=day_of_week,
                mode=mode,
                open_time=int(open_time) if open_time else None,
                close_time=int(close_time) if close_time else None,
            )
        )
    return WaBusinessHours(timezone=node.attrs.get("timezone"), config=config)


def _parse_profile_options(node: BinaryNode) -> dict[str, str]:
    options: dict[str, str] = {}
    for child in get_node_children(node):
        text = get_node_text_content(child)
        if text is not None:
            options[child.tag] = text
    return options


def parse_business_profile_node(node: BinaryNode) -> WaBusinessProfileResult | None:
    """Parse a ``<profile>`` business child; ``None`` when the tag does not match."""
    if node.tag != _BIZ_TAGS["PROFILE"]:
        return None
    jid = node.attrs.get("jid")
    if not jid:
        return None
    entry = WaBusinessProfileResult(jid=jid, tag=node.attrs.get("tag"))
    children = node.content
    if not isinstance(children, list):
        return entry
    websites: list[WaBusinessWebsite] = []
    description: str | None = None
    address: str | None = None
    email: str | None = None
    categories: list[WaBusinessCategory] | None = None
    business_hours: WaBusinessHours | None = None
    latitude: float | None = None
    longitude: float | None = None
    profile_options: dict[str, str] | None = None
    for child in children:
        text = get_node_text_content(child)
        if child.tag == "description":
            if text is not None:
                description = text
        elif child.tag == "address":
            if text is not None:
                address = text
        elif child.tag == "email":
            if text is not None:
                email = text
        elif child.tag == "website":
            if text is not None:
                websites.append(WaBusinessWebsite(url=text))
        elif child.tag == "latitude":
            if text is not None:
                try:
                    value = float(text)
                except ValueError:
                    value = float("nan")
                if value == value:
                    latitude = value
        elif child.tag == "longitude":
            if text is not None:
                try:
                    value = float(text)
                except ValueError:
                    value = float("nan")
                if value == value:
                    longitude = value
        elif child.tag == "categories":
            categories = _parse_business_categories(child)
        elif child.tag == "business_hours":
            business_hours = _parse_business_hours_node(child)
        elif child.tag == "profile_options":
            profile_options = _parse_profile_options(child)
    return WaBusinessProfileResult(
        jid=jid,
        tag=entry.tag,
        description=description,
        address=address,
        email=email,
        websites=websites or None,
        categories=categories,
        business_hours=business_hours,
        latitude=latitude,
        longitude=longitude,
        profile_options=profile_options,
    )


def _parse_subscriptions_list(node: BinaryNode) -> list[WaBusinessSubscription]:
    subs: list[WaBusinessSubscription] = []
    for sub in get_node_children_by_tag(node, "subscription"):
        sub_id = sub.attrs.get("id")
        status = sub.attrs.get("status")
        if not sub_id or not status:
            continue
        subs.append(
            WaBusinessSubscription(
                id=sub_id,
                status=status,
                tier=parse_optional_int(sub.attrs.get("subscription_tier")),
                source=sub.attrs.get("source"),
                start_time=parse_optional_int(sub.attrs.get("subscription_start_time")),
                creation_time=parse_optional_int(
                    sub.attrs.get("subscription_creation_time")
                ),
                expiration_date=parse_optional_int(
                    sub.attrs.get("subscription_end_time")
                ),
            )
        )
    return subs


def _parse_feature_flags_list(node: BinaryNode) -> list[WaBusinessFeatureFlag]:
    flags: list[WaBusinessFeatureFlag] = []
    for flag in get_node_children_by_tag(node, "feature_flag"):
        name = flag.attrs.get("name")
        if not name:
            continue
        enabled = (flag.attrs.get("enabled") or "").lower() == "true"
        flags.append(
            WaBusinessFeatureFlag(
                name=name,
                enabled=enabled,
                expiration_time=parse_optional_int(flag.attrs.get("expiration_time")),
                limit=parse_optional_int(flag.attrs.get("limit")),
            )
        )
    return flags


def _parse_product_ids(catalog_node: BinaryNode) -> list[str]:
    ids: list[str] = []
    for product in get_node_children_by_tag(catalog_node, "product"):
        id_node = find_node_child(product, WA_NODE_TAGS["ID"])
        if id_node is None:
            continue
        text = get_node_text_content(id_node)
        if text:
            ids.append(text)
    return ids


def _parse_collection_updates(
    catalog_node: BinaryNode,
) -> list[WaBusinessCollectionUpdate]:
    collections: list[WaBusinessCollectionUpdate] = []
    for collection in get_node_children_by_tag(catalog_node, "collection"):
        collection_id = collection.attrs.get("id")
        if not collection_id:
            continue
        review_status: str | None = None
        reject_reason: str | None = None
        commerce_url: str | None = None
        status_info = find_node_child(collection, "status_info")
        if status_info is not None:
            status_node = find_node_child(status_info, WA_NODE_TAGS["STATUS"])
            if status_node is not None:
                text = get_node_text_content(status_node)
                if text:
                    review_status = text
            reject_node = find_node_child(status_info, "reject_reason")
            if reject_node is not None:
                text = get_node_text_content(reject_node)
                if text:
                    reject_reason = text
            commerce_node = find_node_child(status_info, "commerce_url")
            if commerce_node is not None:
                text = get_node_text_content(commerce_node)
                if text:
                    commerce_url = text
        collections.append(
            WaBusinessCollectionUpdate(
                id=collection_id,
                review_status=review_status,
                reject_reason=reject_reason,
                commerce_url=commerce_url,
            )
        )
    return collections


def _parse_single_business_event(
    notification_node: BinaryNode,
) -> WaBusinessEvent | None:
    base: dict[str, Any] = {
        "raw_node": notification_node,
        "stanza_id": notification_node.attrs.get("id"),
        "chat_jid": notification_node.attrs.get("from"),
        "stanza_type": notification_node.attrs.get("type"),
        "offline": "offline" in notification_node.attrs,
        "timestamp_seconds": parse_optional_int(notification_node.attrs.get("t")),
    }

    verified_name = find_node_child(notification_node, _BIZ_TAGS["VERIFIED_NAME"])
    if verified_name is not None:
        vn_jid = verified_name.attrs.get("jid")
        if vn_jid:
            parsed = parse_verified_name_node(verified_name)
            if parsed is None:
                return None
            return WaBusinessEvent(
                action="verified_name_update",
                biz_jid=vn_jid,
                verified_name=parsed,
                **base,
            )
        vn_hash = verified_name.attrs.get("hash")
        if vn_hash:
            return WaBusinessEvent(
                action="verified_name_stale", biz_hash=vn_hash, **base
            )
        return None

    remove = find_node_child(notification_node, _BIZ_TAGS["REMOVE"])
    if remove is not None:
        rm_jid = remove.attrs.get("jid")
        if rm_jid:
            return WaBusinessEvent(action="business_removed", biz_jid=rm_jid, **base)
        rm_hash = remove.attrs.get("hash")
        if rm_hash:
            return WaBusinessEvent(action="business_removed", biz_hash=rm_hash, **base)
        return None

    profile = find_node_child(notification_node, _BIZ_TAGS["PROFILE"])
    if profile is not None:
        profile_hash = profile.attrs.get("hash")
        if profile_hash:
            return WaBusinessEvent(
                action="profile_update", biz_hash=profile_hash, **base
            )
        return WaBusinessEvent(
            action="profile_update", biz_jid=notification_node.attrs.get("from"), **base
        )

    catalog = find_node_child(notification_node, _BIZ_TAGS["PRODUCT_CATALOG"])
    if catalog is not None:
        from_jid = notification_node.attrs.get("from")
        if find_node_child(catalog, "product") is not None:
            return WaBusinessEvent(
                action="product_update",
                biz_jid=from_jid,
                product_ids=_parse_product_ids(catalog),
                **base,
            )
        if find_node_child(catalog, "collection") is not None:
            return WaBusinessEvent(
                action="collection_update",
                biz_jid=from_jid,
                collections=_parse_collection_updates(catalog),
                **base,
            )
        return None

    subscriptions = find_node_child(notification_node, _BIZ_TAGS["SUBSCRIPTIONS"])
    feature_flags = find_node_child(notification_node, _BIZ_TAGS["FEATURE_FLAGS"])
    if subscriptions is not None or feature_flags is not None:
        return WaBusinessEvent(
            action="subscriptions_update",
            biz_jid=notification_node.attrs.get("from"),
            subscriptions=_parse_subscriptions_list(subscriptions)
            if subscriptions is not None
            else [],
            feature_flags=_parse_feature_flags_list(feature_flags)
            if feature_flags is not None
            else [],
            **base,
        )
    return None


def parse_business_notification_events(
    notification_node: BinaryNode,
) -> WaParseBusinessNotificationResult:
    """Parse a ``business`` notification into typed events plus unhandled stanzas."""
    from zapy._client.events.incoming import WaIncomingUnhandledStanzaEvent

    if (
        notification_node.tag != WA_NODE_TAGS["NOTIFICATION"]
        or notification_node.attrs.get("type") != WA_NOTIFICATION_TYPES["BUSINESS"]
    ):
        return WaParseBusinessNotificationResult(events=[], unhandled=[])

    def _unhandled(reason: str) -> WaIncomingUnhandledStanzaEvent:
        return WaIncomingUnhandledStanzaEvent(
            raw_node=notification_node,
            stanza_id=notification_node.attrs.get("id"),
            chat_jid=notification_node.attrs.get("from"),
            stanza_type=notification_node.attrs.get("type"),
            offline="offline" in notification_node.attrs,
            reason=reason,
        )

    try:
        event = _parse_single_business_event(notification_node)
        if event is not None:
            return WaParseBusinessNotificationResult(events=[event], unhandled=[])
        children = get_node_children(notification_node)
        child_tag = children[0].tag if children else "empty"
        stanza_type = notification_node.attrs.get("type") or "undefined"
        return WaParseBusinessNotificationResult(
            events=[],
            unhandled=[
                _unhandled(f"notification.{stanza_type}.{child_tag}.not_supported")
            ],
        )
    except Exception:
        stanza_type = notification_node.attrs.get("type") or "undefined"
        return WaParseBusinessNotificationResult(
            events=[],
            unhandled=[_unhandled(f"notification.{stanza_type}.parse_failed")],
        )
