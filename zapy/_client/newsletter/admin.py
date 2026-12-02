"""Admin-side newsletter operations (mirrors ``src/client/newsletter/admin.ts``)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from zapy._client.newsletter.mex import (
    WaNewsletterMexDeps,
    ensure_tos_accepted,
    run_mex,
)
from zapy._client.newsletter.parse import (
    parse_admin_capabilities,
    parse_admin_info,
    parse_admin_invite_result,
    parse_followers,
    parse_newsletter_metadata,
    parse_pending_invites,
    parse_poll_voters,
    parse_reaction_senders,
)
from zapy._client.newsletter.types import (
    WaNewsletterAdminInfo,
    WaNewsletterAdminInviteInput,
    WaNewsletterAdminInviteResult,
    WaNewsletterCreateInput,
    WaNewsletterFollowersOptions,
    WaNewsletterFollowersPage,
    WaNewsletterInsightMetricRequest,
    WaNewsletterMetadata,
    WaNewsletterUpdateInput,
)
from zapy._transport.node.query import assert_iq_result
from zapy._util.bytes import bytes_to_base64


@dataclass(frozen=True, slots=True)
class WaNewsletterAdminOpsDeps:
    """Dependencies for the admin operation set."""

    mex: WaNewsletterMexDeps


def _base64_picture(picture: bytes | None) -> str | None:
    return bytes_to_base64(picture) if picture is not None else None


class WaNewsletterAdminOps:
    """Admin-side newsletter operations (create/update/delete + insights)."""

    def __init__(self, deps: WaNewsletterMexDeps) -> None:
        self._deps = deps

    async def create(self, input: WaNewsletterCreateInput) -> WaNewsletterMetadata:
        """Create a newsletter (auto-accepts the creation TOS first)."""
        await ensure_tos_accepted(self._deps, "creation")
        data = await run_mex(
            self._deps,
            "CreateNewsletter",
            {
                "input": {
                    "name": input.name,
                    "description": input.description,
                    "picture": _base64_picture(input.picture),
                }
            },
        )
        envelope = (data or {}).get("xwa2_newsletter_create")
        if not envelope:
            raise ValueError("newsletter create returned no envelope")
        return parse_newsletter_metadata(envelope)

    async def update(
        self, newsletter_jid: str, input: WaNewsletterUpdateInput
    ) -> WaNewsletterMetadata:
        """Update the newsletter's editable fields."""
        updates: dict[str, Any] = {}
        if input.name is not None:
            updates["name"] = input.name
        if input.description is not None:
            updates["description"] = input.description
        if input.has_picture:
            updates["picture"] = _base64_picture(input.picture)
        if input.reaction_codes_setting is not None:
            updates["reaction_codes"] = {"value": input.reaction_codes_setting}
        data = await run_mex(
            self._deps,
            "UpdateNewsletter",
            {"newsletter_id": newsletter_jid, "updates": updates},
        )
        envelope = (data or {}).get("xwa2_newsletter_update")
        if not envelope:
            raise ValueError("newsletter update returned no envelope")
        return parse_newsletter_metadata(envelope)

    async def delete(self, newsletter_jid: str) -> None:
        """Permanently delete the newsletter (irreversible)."""
        await run_mex(self._deps, "DeleteNewsletter", {"newsletter_id": newsletter_jid})

    async def fetch_admin_info(self, newsletter_jid: str) -> WaNewsletterAdminInfo:
        """Fetch the admin-only metadata view."""
        data = await run_mex(
            self._deps,
            "FetchNewsletterAdminInfo",
            {"newsletter_id": newsletter_jid},
        )
        return parse_admin_info(data)

    async def fetch_admin_capabilities(self, newsletter_jid: str) -> frozenset[str]:
        """Fetch the admin capabilities granted to the account."""
        data = await run_mex(
            self._deps,
            "FetchNewsletterAdminCapabilities",
            {"newsletter_id": newsletter_jid},
        )
        return parse_admin_capabilities(data)

    async def fetch_followers(
        self,
        newsletter_jid: str,
        options: WaNewsletterFollowersOptions | None = None,
    ) -> WaNewsletterFollowersPage:
        """List newsletter followers (paged)."""
        data = await run_mex(
            self._deps,
            "FetchNewsletterFollowers",
            {
                "input": {
                    "newsletter_id": newsletter_jid,
                    "count": options.count if options else 50,
                }
            },
        )
        return parse_followers(data)

    async def fetch_insights(
        self,
        newsletter_jid: str,
        metrics: list[WaNewsletterInsightMetricRequest],
    ) -> Any | None:
        """Fetch admin analytics for the requested metric set."""
        if not metrics:
            raise ValueError(
                "newsletter fetchInsights requires at least one metric request"
            )
        return await run_mex(
            self._deps,
            "FetchNewsletterInsights",
            {
                "input": {
                    "newsletter_id": newsletter_jid,
                    "metrics": [
                        {
                            "id": str(metric.id),
                            "type": metric.type,
                            "group_by": metric.group_by,
                            "limit": metric.limit,
                        }
                        for metric in metrics
                    ],
                }
            },
        )

    async def fetch_reports(self) -> Any | None:
        """Fetch moderation reports raised against owned newsletters."""
        return await run_mex(self._deps, "FetchNewsletterReports", {})

    async def fetch_pending_invites(self, newsletter_jid: str) -> tuple[str, ...]:
        """Fetch JIDs of pending admin invites."""
        data = await run_mex(
            self._deps,
            "FetchNewsletterPendingInvites",
            {"newsletter_id": newsletter_jid},
        )
        return parse_pending_invites(data)

    async def fetch_enforcements(self, newsletter_jid: str) -> Any | None:
        """Fetch moderation enforcement state."""
        return await run_mex(
            self._deps,
            "FetchNewsletterEnforcements",
            {"newsletter_id": newsletter_jid},
        )

    async def fetch_poll_voters(
        self,
        newsletter_jid: str,
        message_server_id: int,
        vote_hash: str,
        limit: int = 50,
    ) -> dict[str, tuple[Any, ...]]:
        """List voters of a newsletter poll, grouped by selected option."""
        data = await run_mex(
            self._deps,
            "FetchNewsletterPollVoters",
            {
                "input": {
                    "newsletter_id": newsletter_jid,
                    "server_id": str(message_server_id),
                    "vote_hash": vote_hash,
                    "limit": limit,
                }
            },
        )
        return parse_poll_voters(data)

    async def fetch_message_reaction_senders(
        self, newsletter_jid: str, message_server_id: int
    ) -> tuple[Any, ...]:
        """List reaction senders for a newsletter message, grouped by emoji."""
        data = await run_mex(
            self._deps,
            "FetchNewsletterMessageReactionSenderList",
            {
                "input": {
                    "id": newsletter_jid,
                    "server_id": str(message_server_id),
                }
            },
        )
        return parse_reaction_senders(data)

    async def log_exposures(self, exposures: list[dict[str, str]]) -> None:
        """Report capability exposures back to the server for telemetry."""
        await run_mex(
            self._deps,
            "LogNewsletterExposures",
            {
                "input": {
                    "exposures": [
                        {
                            "newsletter_id": exposure["newsletter_jid"],
                            "capability": exposure["capability"],
                        }
                        for exposure in exposures
                    ]
                }
            },
        )

    async def change_owner(self, input: WaNewsletterAdminInviteInput) -> None:
        """Transfer newsletter ownership to a previously-invited admin."""
        await run_mex(
            self._deps,
            "ChangeNewsletterOwner",
            {"newsletter_id": input.newsletter_jid, "user_id": input.user_jid},
        )

    async def demote_admin(self, input: WaNewsletterAdminInviteInput) -> None:
        """Demote an admin back to a regular follower."""
        await run_mex(
            self._deps,
            "DemoteNewsletterAdmin",
            {"newsletter_id": input.newsletter_jid, "user_id": input.user_jid},
        )

    async def create_admin_invite(
        self, input: WaNewsletterAdminInviteInput
    ) -> WaNewsletterAdminInviteResult:
        """Send an admin invite; returns the invite envelope/expiry."""
        data = await run_mex(
            self._deps,
            "CreateNewsletterAdminInvite",
            {"newsletter_id": input.newsletter_jid, "user_id": input.user_jid},
        )
        return parse_admin_invite_result(data)

    async def accept_admin_invite(self, newsletter_jid: str) -> None:
        """Accept a pending admin invite (auto-accepts the admin-invite TOS)."""
        await ensure_tos_accepted(self._deps, "admin_invite")
        await run_mex(
            self._deps,
            "AcceptNewsletterAdminInvite",
            {"newsletter_id": newsletter_jid},
        )

    async def revoke_admin_invite(self, input: WaNewsletterAdminInviteInput) -> None:
        """Revoke a previously-sent admin invite."""
        await run_mex(
            self._deps,
            "RevokeNewsletterAdminInvite",
            {"newsletter_id": input.newsletter_jid, "user_id": input.user_jid},
        )

    async def query_tos_state(self, notice_ids: list[str]) -> Any:
        """Return the TOS acceptance state for the given notice ids."""
        from zapy._client.newsletter.mex import (
            build_tos_query_iq,
            parse_tos_query_response,
        )

        if self._deps.query_with_context is None:
            raise ValueError("newsletter queryTosState requires queryWithContext")
        response = await self._deps.query_with_context(
            "newsletter.query_tos", build_tos_query_iq(notice_ids), None
        )
        assert_iq_result(response, "newsletter.query_tos")
        return parse_tos_query_response(response)

    async def accept_tos(self, notice_ids: list[str]) -> None:
        """Accept the given TOS notice ids on behalf of the current account."""
        from zapy._client.newsletter.mex import build_tos_update_iq

        if self._deps.query_with_context is None:
            raise ValueError("newsletter acceptTos requires queryWithContext")
        response = await self._deps.query_with_context(
            "newsletter.accept_tos", build_tos_update_iq(notice_ids), None
        )
        assert_iq_result(response, "newsletter.accept_tos")


def create_admin_ops(deps: WaNewsletterMexDeps) -> WaNewsletterAdminOps:
    """Build the admin operation set (mirrors ``createAdminOps``)."""
    return WaNewsletterAdminOps(deps)


__all__: list[str] = [
    "WaNewsletterAdminOps",
    "WaNewsletterAdminOpsDeps",
    "create_admin_ops",
]
