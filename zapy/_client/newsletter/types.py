"""Newsletter record types (mirrors ``src/client/newsletter/types.ts``).

Raw mex envelopes arrive as plain ``dict[str, Any]`` (the typed mex layer
belongs to another worker); the parsers in :mod:`zapy._client.newsletter.parse`
turn them into these records.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

WaNewsletterStateType = Literal[
    "ACTIVE", "SUSPENDED", "GEOSUSPENDED", "DELETED", "NON_EXISTING"
]
WaNewsletterViewRole = Literal["GUEST", "SUBSCRIBER", "ADMIN", "OWNER"]
WaNewsletterDirectoryView = Literal[
    "RECOMMENDED", "NEW", "POPULAR", "FEATURED", "TRENDING"
]

# Mirrors ``WA_NEWSLETTER_VIEW_ROLES`` (``src/protocol/newsletter.ts``).
NEWSLETTER_VIEW_ROLES: dict[str, str] = {
    "GUEST": "GUEST",
    "SUBSCRIBER": "SUBSCRIBER",
    "ADMIN": "ADMIN",
    "OWNER": "OWNER",
}

# Mirrors ``WA_NEWSLETTER_MUTE_TYPES`` / ``WA_NEWSLETTER_MUTE_VALUES``.
NEWSLETTER_MUTE_TYPES: dict[str, str] = {
    "ADMIN_ACTIVITY": "MUTE_ADMIN_ACTIVITY",
    "FOLLOWER_ACTIVITY": "MUTE_FOLLOWER_ACTIVITY",
}
NEWSLETTER_MUTE_VALUES: dict[str, str] = {"ON": "ON", "OFF": "OFF"}

# Mirrors ``WA_NEWSLETTER_SEND_TYPES``.
NEWSLETTER_SEND_TYPES: dict[str, str] = {
    "TEXT": "text",
    "MEDIA": "media",
    "REACTION": "reaction",
    "REVOKE": "revoke",
}


@dataclass(frozen=True, slots=True)
class WaNewsletterPicture:
    """Newsletter picture reference."""

    url: str | None = None
    direct_path: str | None = None
    id: str | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterMetadata:
    """Full newsletter metadata view."""

    jid: str = ""
    state: str = "ACTIVE"
    creation_time: int | None = None
    name: str | None = None
    name_update_time: int | None = None
    description: str | None = None
    description_update_time: int | None = None
    picture: WaNewsletterPicture | None = None
    preview: WaNewsletterPicture | None = None
    invite: str | None = None
    handle: str | None = None
    subscribers_count: int | None = None
    verification: str | None = None
    viewer_role: str | None = None
    muted_admin: bool | None = None
    muted_follower: bool | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterFetchOptions:
    """Metadata fetch toggles (mirrors ``WaNewsletterFetchOptions``)."""

    fetch_viewer_metadata: bool | None = None
    fetch_creation_time: bool | None = None
    fetch_full_image: bool | None = None
    fetch_wamo_sub: bool | None = None
    view_role: str = "SUBSCRIBER"


@dataclass(frozen=True, slots=True)
class WaNewsletterInsightMetricRequest:
    """One analytics metric request (``id`` is stringified on the wire)."""

    id: int | str = 0
    type: str = ""
    group_by: dict[str, Any] | None = None
    limit: int | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterDirectorySearchOptions:
    """Directory search filters."""

    search_text: str = ""
    start_cursor: str | None = None
    limit: int = 100
    categories: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class WaNewsletterDirectoryListOptions:
    """Paged directory listing filters."""

    view: str = "RECOMMENDED"
    country_codes: tuple[str, ...] = ()
    categories: tuple[str, ...] = ()
    start_cursor: str | None = None
    limit: int = 25


@dataclass(frozen=True, slots=True)
class WaNewsletterRecommendedOptions:
    """Recommendation query options."""

    limit: int = 25
    country_codes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class WaNewsletterSimilarOptions:
    """Similar-newsletter query options."""

    limit: int = 10
    country_codes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class WaNewsletterFollowersOptions:
    """Follower-page query options."""

    count: int = 50


@dataclass(frozen=True, slots=True)
class WaNewsletterDirectoryCategoriesPreviewOptions:
    """Category-carousel preview options."""

    categories: tuple[str, ...] = ()
    country_code: str | None = None
    per_category_limit: int = 10


@dataclass(frozen=True, slots=True)
class WaNewsletterCapabilityExposure:
    """One capability exposure telemetry entry."""

    newsletter_jid: str = ""
    capability: str = ""


@dataclass(frozen=True, slots=True)
class WaNewsletterCreateInput:
    """Newsletter creation input (``picture`` is uploaded as JPEG bytes)."""

    name: str = ""
    description: str | None = None
    picture: bytes | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterUpdateInput:
    """Newsletter update input (``picture=None`` clears it)."""

    name: str | None = None
    description: str | None = None
    picture: bytes | None = None
    has_picture: bool = False
    reaction_codes_setting: str | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterMuteInput:
    """Mute/unmute input."""

    newsletter_jid: str = ""
    mute: bool = False
    type: str = "follower"


@dataclass(frozen=True, slots=True)
class WaNewsletterAdminInviteInput:
    """Admin invite target."""

    newsletter_jid: str = ""
    user_jid: str = ""


@dataclass(frozen=True, slots=True)
class WaNewsletterAdminInviteResult:
    """Admin invite envelope."""

    invite_id: str | None = None
    expiration_time: int | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterSendOptions:
    """Newsletter send options."""

    stanza_id: str | None = None
    context_info: Any | None = None
    additional_attributes: dict[str, str] | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterSendResult:
    """Newsletter publish result (mirrors ``WaMessagePublishResult``)."""

    id: str = ""
    timestamp_ms: int | None = None
    upload: Any | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterReactInput:
    """Reaction input."""

    newsletter_jid: str = ""
    parent_message_server_id: int = 0
    reaction_code: str = ""
    stanza_id: str | None = None
    revoke: bool = False


@dataclass(frozen=True, slots=True)
class WaNewsletterRevokeInput:
    """Revoke input."""

    newsletter_jid: str = ""
    original_message_id: str = ""


@dataclass(frozen=True, slots=True)
class WaNewsletterVotePollInput:
    """Poll-vote input."""

    newsletter_jid: str = ""
    parent_message_server_id: int = 0
    votes: tuple[bytes, ...] = ()
    stanza_id: str | None = None
    content_type: str | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterViewReceiptInput:
    """View-receipt input."""

    newsletter_jid: str = ""
    item_server_ids: tuple[int, ...] = ()
    stanza_id: str | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterAdminInfo:
    """Admin-only metadata view."""

    admin_profile: WaNewsletterAdminProfile | None = None
    admin_count: int | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterAdminProfile:
    """Admin profile card."""

    id: str | None = None
    name: str | None = None
    picture_id: str | None = None
    picture_direct_path: str | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterFollower:
    """One directory/follower entry."""

    id: str = ""
    display_name: str | None = None
    role: str | None = None
    phone_jid: str | None = None
    username: str | None = None
    follow_time: int | None = None
    admin_profile: WaNewsletterAdminProfile | None = None


@dataclass(frozen=True, slots=True)
class WaPageInfo:
    """Cursor page info."""

    has_next_page: bool | None = None
    has_previous_page: bool | None = None
    start_cursor: str | None = None
    end_cursor: str | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterFollowersPage:
    """One follower page."""

    followers: tuple[WaNewsletterFollower, ...] = ()


@dataclass(frozen=True, slots=True)
class WaNewsletterDirectoryResults:
    """Directory query results."""

    results: tuple[WaNewsletterMetadata, ...] = ()
    page_info: WaPageInfo | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterDirectoryCategoryPreview:
    """One category carousel card."""

    category: str = ""
    category_title: str | None = None
    newsletters: tuple[WaNewsletterMetadata, ...] = ()


@dataclass(frozen=True, slots=True)
class WaNewsletterDehydratedMetadata:
    """Lightweight metadata view."""

    jid: str = ""
    subscribers_count: int | None = None
    verification: str | None = None
    reaction_codes_setting: str | None = None
    wamo_sub_plan_id: str | None = None
    wamo_sub_status: str | None = None


@dataclass(frozen=True, slots=True)
class WaNewsletterReactionSenders:
    """Reaction-code group with sender list."""

    reaction_code: str = ""
    senders: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True, slots=True)
class WaNewsletterPollVoter:
    """One poll voter."""

    id: str = ""
    time: int | None = None


__all__: list[str] = [
    "NEWSLETTER_MUTE_TYPES",
    "NEWSLETTER_MUTE_VALUES",
    "NEWSLETTER_SEND_TYPES",
    "NEWSLETTER_VIEW_ROLES",
    "WaNewsletterAdminInfo",
    "WaNewsletterAdminInviteInput",
    "WaNewsletterAdminInviteResult",
    "WaNewsletterAdminProfile",
    "WaNewsletterCapabilityExposure",
    "WaNewsletterCreateInput",
    "WaNewsletterDehydratedMetadata",
    "WaNewsletterDirectoryCategoriesPreviewOptions",
    "WaNewsletterDirectoryCategoryPreview",
    "WaNewsletterDirectoryListOptions",
    "WaNewsletterDirectoryResults",
    "WaNewsletterDirectorySearchOptions",
    "WaNewsletterDirectoryView",
    "WaNewsletterFetchOptions",
    "WaNewsletterFollower",
    "WaNewsletterFollowersOptions",
    "WaNewsletterFollowersPage",
    "WaNewsletterInsightMetricRequest",
    "WaNewsletterMetadata",
    "WaNewsletterMuteInput",
    "WaNewsletterPicture",
    "WaNewsletterPollVoter",
    "WaNewsletterReactInput",
    "WaNewsletterReactionSenders",
    "WaNewsletterRecommendedOptions",
    "WaNewsletterRevokeInput",
    "WaNewsletterSendOptions",
    "WaNewsletterSendResult",
    "WaNewsletterSimilarOptions",
    "WaNewsletterStateType",
    "WaNewsletterUpdateInput",
    "WaNewsletterViewReceiptInput",
    "WaNewsletterViewRole",
    "WaNewsletterVotePollInput",
    "WaPageInfo",
]
