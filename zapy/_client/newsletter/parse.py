"""Newsletter mex response parsers (mirrors ``src/client/newsletter/parse.ts``).

Envelopes are plain ``dict[str, Any]`` (the typed mex layer belongs to
another worker); every parser tolerates missing branches and returns typed
records from :mod:`zapy._client.newsletter.types`.
"""

from __future__ import annotations

import math
from typing import Any

from zapy._client.newsletter.types import (
    NEWSLETTER_MUTE_TYPES,
    NEWSLETTER_MUTE_VALUES,
    WaNewsletterAdminInfo,
    WaNewsletterAdminInviteResult,
    WaNewsletterAdminProfile,
    WaNewsletterDehydratedMetadata,
    WaNewsletterDirectoryCategoryPreview,
    WaNewsletterDirectoryResults,
    WaNewsletterFollowersPage,
    WaNewsletterFollower,
    WaNewsletterMetadata,
    WaNewsletterPicture,
    WaNewsletterPollVoter,
    WaNewsletterReactionSenders,
    WaPageInfo,
)

_MetadataEnvelope = dict[str, Any]


def _as_undef(value: Any) -> Any | None:
    return None if value is None else value


def try_as_number(value: Any) -> int | float | None:
    """Coerce a mex scalar to a number (mirrors ``tryAsNumber``)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text, 10)
        except ValueError:
            try:
                parsed = float(text)
            except ValueError:
                return None
            return parsed if math.isfinite(parsed) else None
    return None


def _parse_picture(raw: Any) -> WaNewsletterPicture | None:
    if not isinstance(raw, dict):
        return None
    if not raw.get("id") and not raw.get("direct_path"):
        return None
    return WaNewsletterPicture(id=raw.get("id"), direct_path=raw.get("direct_path"))


def _parse_admin_profile(raw: Any) -> WaNewsletterAdminProfile | None:
    if not isinstance(raw, dict) or not raw.get("name"):
        return None
    raw_picture = raw.get("picture")
    picture: dict[str, Any] = raw_picture if isinstance(raw_picture, dict) else {}
    return WaNewsletterAdminProfile(
        id=raw.get("id"),
        name=raw.get("name"),
        picture_id=picture.get("id"),
        picture_direct_path=picture.get("direct_path"),
    )


def _parse_page_info(raw: Any) -> WaPageInfo | None:
    if not isinstance(raw, dict):
        return None
    return WaPageInfo(
        has_next_page=raw.get("hasNextPage"),
        has_previous_page=raw.get("hasPreviousPage"),
        start_cursor=raw.get("startCursor"),
        end_cursor=raw.get("endCursor"),
    )


def parse_newsletter_metadata(
    envelope: _MetadataEnvelope | None,
) -> WaNewsletterMetadata:
    """Parse a newsletter metadata envelope (mirrors ``parseNewsletterMetadata``)."""
    meta: dict[str, Any] = (envelope or {}).get("thread_metadata") or {}
    viewer: dict[str, Any] = (envelope or {}).get("viewer_metadata") or {}
    name: dict[str, Any] = meta.get("name") or {}
    description: dict[str, Any] = meta.get("description") or {}

    muted_admin: bool | None = None
    muted_follower: bool | None = None
    for setting in viewer.get("settings") or []:
        if not isinstance(setting, dict):
            continue
        if setting.get("type") == NEWSLETTER_MUTE_TYPES["ADMIN_ACTIVITY"]:
            muted_admin = setting.get("value") == NEWSLETTER_MUTE_VALUES["ON"]
        elif setting.get("type") == NEWSLETTER_MUTE_TYPES["FOLLOWER_ACTIVITY"]:
            muted_follower = setting.get("value") == NEWSLETTER_MUTE_VALUES["ON"]

    state_raw = (envelope or {}).get("state")
    state = state_raw.get("type", "ACTIVE") if isinstance(state_raw, dict) else "ACTIVE"
    return WaNewsletterMetadata(
        jid=(envelope or {}).get("id") or "",
        state=state,
        creation_time=_as_undef(try_as_number(meta.get("creation_time"))),
        name=name.get("text"),
        name_update_time=_as_undef(try_as_number(name.get("update_time"))),
        description=description.get("text"),
        description_update_time=_as_undef(
            try_as_number(description.get("update_time"))
        ),
        picture=_parse_picture(meta.get("picture")),
        preview=_parse_picture(meta.get("preview")),
        invite=meta.get("invite"),
        handle=meta.get("handle"),
        subscribers_count=_as_undef(try_as_number(meta.get("subscribers_count"))),
        verification=meta.get("verification"),
        viewer_role=viewer.get("role"),
        muted_admin=muted_admin,
        muted_follower=muted_follower,
    )


def parse_admin_info(data: _MetadataEnvelope | None) -> WaNewsletterAdminInfo:
    """Parse the admin-info envelope (mirrors ``parseAdminInfo``)."""
    admin = (data or {}).get("xwa2_newsletter_admin")
    if not isinstance(admin, dict):
        return WaNewsletterAdminInfo(admin_profile=None)
    return WaNewsletterAdminInfo(
        admin_count=admin.get("admin_count"),
        admin_profile=_parse_admin_profile(admin.get("admin_profile")),
    )


def parse_admin_capabilities(data: _MetadataEnvelope | None) -> frozenset[str]:
    """Parse the admin capability set (mirrors ``parseAdminCapabilities``)."""
    admin = (data or {}).get("xwa2_newsletter_admin")
    if not isinstance(admin, dict):
        return frozenset()
    return frozenset(admin.get("capabilities") or [])


def parse_pending_invites(data: _MetadataEnvelope | None) -> tuple[str, ...]:
    """Parse pending admin invite user ids (mirrors ``parsePendingInvites``)."""
    admin = (data or {}).get("xwa2_newsletter_admin")
    invites = admin.get("pending_admin_invites") if isinstance(admin, dict) else []
    result: list[str] = []
    for invite in invites or []:
        user_id = None
        if isinstance(invite, dict):
            user = invite.get("user") or {}
            if isinstance(user, dict):
                user_id = user.get("id")
        if user_id:
            result.append(user_id)
    return tuple(result)


def parse_followers(data: _MetadataEnvelope | None) -> WaNewsletterFollowersPage:
    """Parse the follower page (mirrors ``parseFollowers``)."""
    followers_wrap = ((data or {}).get("xwa2_newsletter_followers") or {}).get(
        "followers"
    )
    followers: list[WaNewsletterFollower] = []
    edges = followers_wrap.get("edges") if isinstance(followers_wrap, dict) else None
    for edge in edges or []:
        if not isinstance(edge, dict):
            continue
        node = edge.get("node") or {}
        if not isinstance(node, dict):
            continue
        follower_id = node.get("id")
        if not isinstance(follower_id, str) or not follower_id:
            continue
        username_info = node.get("username_info") or {}
        followers.append(
            WaNewsletterFollower(
                id=follower_id,
                display_name=node.get("display_name"),
                role=edge.get("role"),
                phone_jid=node.get("pn"),
                username=username_info.get("username")
                if isinstance(username_info, dict)
                else None,
                follow_time=_as_undef(try_as_number(edge.get("follow_time"))),
                admin_profile=_parse_admin_profile(edge.get("admin_profile")),
            )
        )
    return WaNewsletterFollowersPage(followers=tuple(followers))


def _parse_directory_response(root: Any) -> WaNewsletterDirectoryResults:
    results: list[WaNewsletterMetadata] = []
    page_info: WaPageInfo | None = None
    if isinstance(root, dict):
        for envelope in root.get("result") or []:
            if isinstance(envelope, dict):
                results.append(parse_newsletter_metadata(envelope))
        page_info = _parse_page_info(root.get("page_info"))
    return WaNewsletterDirectoryResults(results=tuple(results), page_info=page_info)


def parse_directory_search(
    data: _MetadataEnvelope | None,
) -> WaNewsletterDirectoryResults:
    """Parse directory search results (mirrors ``parseDirectorySearch``)."""
    return _parse_directory_response(
        (data or {}).get("xwa2_newsletters_directory_search")
    )


def parse_directory_list(
    data: _MetadataEnvelope | None,
) -> WaNewsletterDirectoryResults:
    """Parse the paged directory listing (mirrors ``parseDirectoryList``)."""
    return _parse_directory_response(
        (data or {}).get("xwa2_newsletters_directory_list")
    )


def parse_recommended(
    data: _MetadataEnvelope | None,
) -> tuple[WaNewsletterMetadata, ...]:
    """Parse recommended newsletters (mirrors ``parseRecommended``)."""
    return _parse_directory_response(
        (data or {}).get("xwa2_newsletters_recommended")
    ).results


def parse_similar(data: _MetadataEnvelope | None) -> tuple[WaNewsletterMetadata, ...]:
    """Parse similar newsletters (mirrors ``parseSimilar``)."""
    return _parse_directory_response(
        (data or {}).get("xwa2_newsletters_similar")
    ).results


def parse_domains_previewable(
    data: _MetadataEnvelope | None,
) -> dict[str, bool]:
    """Parse previewable-domain flags (mirrors ``parseDomainsPreviewable``)."""
    result: dict[str, bool] = {}
    previews = ((data or {}).get("xwa2_newsletter_message_integrity") or {}).get(
        "url_previews"
    )
    for preview in previews or []:
        if not isinstance(preview, dict):
            continue
        domain = preview.get("url_domain")
        if domain:
            result[domain] = preview.get("is_previewable") is True
    return result


def parse_directory_categories_preview(
    data: _MetadataEnvelope | None,
) -> tuple[WaNewsletterDirectoryCategoryPreview, ...]:
    """Parse the category carousel preview (mirrors the TS parser)."""
    result: list[WaNewsletterDirectoryCategoryPreview] = []
    root = (data or {}).get("xwa2_newsletters_directory_category_preview") or {}
    for entry in root.get("result") or []:
        if not isinstance(entry, dict):
            continue
        category = entry.get("category")
        if not isinstance(category, str) or not category:
            continue
        result.append(
            WaNewsletterDirectoryCategoryPreview(
                category=category,
                category_title=entry.get("category_title"),
                newsletters=tuple(
                    parse_newsletter_metadata(item)
                    for item in entry.get("newsletters") or []
                    if isinstance(item, dict)
                ),
            )
        )
    return tuple(result)


def parse_dehydrated_metadata(
    data: _MetadataEnvelope | None,
) -> WaNewsletterDehydratedMetadata:
    """Parse the lightweight metadata view (mirrors ``parseDehydratedMetadata``)."""
    node = (data or {}).get("xwa2_newsletter") or {}
    meta = node.get("thread_metadata") or {}
    viewer = node.get("viewer_metadata") or {}
    settings = meta.get("settings") or {}
    return WaNewsletterDehydratedMetadata(
        jid=node.get("id") or "",
        subscribers_count=_as_undef(try_as_number(meta.get("subscribers_count"))),
        verification=meta.get("verification"),
        reaction_codes_setting=(settings.get("reaction_codes") or {}).get("value")
        if isinstance(settings, dict)
        else None,
        wamo_sub_plan_id=(meta.get("wamo_sub") or {}).get("plan_id")
        if isinstance(meta.get("wamo_sub"), dict)
        else None,
        wamo_sub_status=viewer.get("wamo_sub_status"),
    )


def parse_admin_invite_result(
    data: _MetadataEnvelope | None,
) -> WaNewsletterAdminInviteResult:
    """Parse the admin-invite result envelope."""
    root = (data or {}).get("xwa2_newsletter_admin_invite_create") or {}
    return WaNewsletterAdminInviteResult(
        invite_id=root.get("id"),
        expiration_time=_as_undef(try_as_number(root.get("invite_expiration_time"))),
    )


def parse_reaction_senders(
    data: _MetadataEnvelope | None,
) -> tuple[WaNewsletterReactionSenders, ...]:
    """Parse reaction-sender groups (mirrors ``parseReactionSenders``)."""
    reactions = ((data or {}).get("xwa2_newsletters_reaction_sender_list") or {}).get(
        "reactions"
    )
    result: list[WaNewsletterReactionSenders] = []
    for entry in reactions or []:
        if not isinstance(entry, dict):
            continue
        senders: list[dict[str, Any]] = []
        edges = (entry.get("sender_list") or {}).get("edges")
        for edge in edges or []:
            if not isinstance(edge, dict):
                continue
            node = edge.get("node") or {}
            if not isinstance(node, dict) or not node.get("id"):
                continue
            sender: dict[str, Any] = {"id": node.get("id")}
            if node.get("profile_pic_direct_path") is not None:
                sender["profile_url"] = node.get("profile_pic_direct_path")
            senders.append(sender)
        result.append(
            WaNewsletterReactionSenders(
                reaction_code=entry.get("reaction_code") or "",
                senders=tuple(senders),
            )
        )
    return tuple(result)


def parse_poll_voters(
    data: _MetadataEnvelope | None,
) -> dict[str, tuple[WaNewsletterPollVoter, ...]]:
    """Parse poll voters keyed by vote hash (mirrors ``parsePollVoters``)."""
    result: dict[str, tuple[WaNewsletterPollVoter, ...]] = {}
    votes = ((data or {}).get("voter_list") or {}).get("votes")
    for group in votes or []:
        if not isinstance(group, dict):
            continue
        vote_hash = group.get("vote_hash")
        if not isinstance(vote_hash, str) or not vote_hash:
            continue
        voters: list[WaNewsletterPollVoter] = []
        edges = (group.get("voter_list") or {}).get("edges")
        for edge in edges or []:
            if not isinstance(edge, dict):
                continue
            node = edge.get("node") or {}
            if not isinstance(node, dict):
                continue
            voter_id = node.get("id")
            if not isinstance(voter_id, str) or not voter_id:
                continue
            action_time = try_as_number(edge.get("action_time"))
            voters.append(
                WaNewsletterPollVoter(
                    id=voter_id,
                    time=None if action_time is None else int(action_time) // 1_000_000,
                )
            )
        result[vote_hash] = tuple(voters)
    return result


__all__: list[str] = [
    "parse_admin_capabilities",
    "parse_admin_info",
    "parse_admin_invite_result",
    "parse_dehydrated_metadata",
    "parse_directory_categories_preview",
    "parse_directory_list",
    "parse_directory_search",
    "parse_domains_previewable",
    "parse_followers",
    "parse_newsletter_metadata",
    "parse_pending_invites",
    "parse_poll_voters",
    "parse_reaction_senders",
    "parse_recommended",
    "parse_similar",
    "try_as_number",
]
