"""Newsletter messaging operations (mirrors ``newsletter/messaging.ts``)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from zapy._client.newsletter.content import (
    BuildNewsletterContentOptions,
    WaNewsletterBuiltContent,
    build_newsletter_message_content,
)
from zapy._client.newsletter.mex import (
    WaNewsletterMexDeps,
    ensure_tos_accepted,
    run_mex,
)
from zapy._client.newsletter.types import (
    NEWSLETTER_MUTE_TYPES,
    NEWSLETTER_MUTE_VALUES,
    WaNewsletterMuteInput,
    WaNewsletterReactInput,
    WaNewsletterRevokeInput,
    WaNewsletterSendOptions,
    WaNewsletterSendResult,
    WaNewsletterViewReceiptInput,
    WaNewsletterVotePollInput,
)
from zapy._transport.node.builders.newsletter import (
    NEWSLETTER_MESSAGE_EDIT_MEDIA,
    NEWSLETTER_MESSAGE_EDIT_TEXT,
    NEWSLETTER_MESSAGE_MEDIA,
    NEWSLETTER_MESSAGE_POLL_CREATION,
    NEWSLETTER_MESSAGE_POLL_VOTE,
    NEWSLETTER_MESSAGE_REACTION,
    NEWSLETTER_MESSAGE_REACTION_REVOKE,
    NEWSLETTER_MESSAGE_REVOKE,
    NEWSLETTER_MESSAGE_TEXT,
    BuildNewsletterMessageInput,
    BuildNewsletterMessageUpdatesInput,
    BuildNewsletterMessagesInput,
    BuildNewsletterViewReceiptInput,
    build_newsletter_message_node,
    build_newsletter_message_updates_iq,
    build_newsletter_messages_iq,
    build_newsletter_subscribe_live_updates_iq,
    build_newsletter_view_receipt_node,
)
from zapy._transport.node.helpers import find_node_child
from zapy._transport.types import BinaryNode

# Mirrors ``WA_NEWSLETTER_NOTIFICATION_TAGS`` (``src/protocol/notification.ts``).
NEWSLETTER_LIVE_UPDATES_TAG: str = "live_updates"


@dataclass(frozen=True, slots=True)
class WaNewsletterMessagingDeps:
    """Messaging dependencies (mirrors ``WaNewsletterMessagingDeps``)."""

    mex: WaNewsletterMexDeps
    send_node: Callable[[BinaryNode], Awaitable[None]]
    publish_message_node: Callable[[BinaryNode], Awaitable[WaNewsletterSendResult]]
    generate_stanza_id: Callable[[], Awaitable[str]]
    content_options: BuildNewsletterContentOptions
    query_with_context: (
        Callable[[str, BinaryNode, int | None], Awaitable[BinaryNode]] | None
    ) = None


def _to_upload_summary(built: WaNewsletterBuiltContent) -> dict[str, Any] | None:
    if built.upload is None:
        return None
    return {
        "url": built.upload.url,
        "directPath": built.upload.direct_path,
        "fileSha256": built.upload.file_sha256,
        "fileLength": built.upload.file_length,
        "metadataUrl": built.upload.metadata_url,
    }


def _build_dispatch_node(
    newsletter_jid: str,
    stanza_id: str,
    built: WaNewsletterBuiltContent,
    edit_parent_message_id: str | None,
    additional_attributes: dict[str, str] | None,
) -> BinaryNode:
    if built.kind == "poll-creation":
        if edit_parent_message_id is not None:
            raise ValueError("newsletter poll creation cannot be sent as an edit")
        return build_newsletter_message_node(
            BuildNewsletterMessageInput(
                kind=NEWSLETTER_MESSAGE_POLL_CREATION,
                to=newsletter_jid,
                id=stanza_id,
                plaintext=built.plaintext,
                additional_attributes=additional_attributes,
            )
        )
    if built.kind == "media":
        if built.media_type is None:
            raise ValueError("newsletter media content missing mediaType attribute")
        if edit_parent_message_id is not None:
            return build_newsletter_message_node(
                BuildNewsletterMessageInput(
                    kind=NEWSLETTER_MESSAGE_EDIT_MEDIA,
                    to=newsletter_jid,
                    parent_message_id=edit_parent_message_id,
                    plaintext=built.plaintext,
                    media_type=built.media_type,
                    additional_attributes=additional_attributes,
                )
            )
        return build_newsletter_message_node(
            BuildNewsletterMessageInput(
                kind=NEWSLETTER_MESSAGE_MEDIA,
                to=newsletter_jid,
                id=stanza_id,
                plaintext=built.plaintext,
                media_type=built.media_type,
                media_handle=built.upload.handle if built.upload else None,
                additional_attributes=additional_attributes,
            )
        )
    if edit_parent_message_id is not None:
        return build_newsletter_message_node(
            BuildNewsletterMessageInput(
                kind=NEWSLETTER_MESSAGE_EDIT_TEXT,
                to=newsletter_jid,
                parent_message_id=edit_parent_message_id,
                plaintext=built.plaintext,
                additional_attributes=additional_attributes,
            )
        )
    return build_newsletter_message_node(
        BuildNewsletterMessageInput(
            kind=NEWSLETTER_MESSAGE_TEXT,
            to=newsletter_jid,
            id=stanza_id,
            plaintext=built.plaintext,
            additional_attributes=additional_attributes,
        )
    )


class WaNewsletterMessagingOps:
    """Newsletter messaging operations (send, react, fetch, follow)."""

    def __init__(self, deps: WaNewsletterMessagingDeps) -> None:
        self._deps = deps

    async def _resolve_stanza_id(self, provided: str | None) -> str:
        if provided is not None:
            return provided
        return await self._deps.generate_stanza_id()

    async def _require_query(
        self, context: str, node: BinaryNode, op: str
    ) -> BinaryNode:
        query = self._deps.query_with_context
        if query is None:
            raise ValueError(f"newsletter {op} requires queryWithContext")
        return await query(context, node, None)

    async def send(
        self,
        newsletter_jid: str,
        content: Any,
        options: WaNewsletterSendOptions | None = None,
    ) -> WaNewsletterSendResult:
        """Publish a message to the newsletter."""
        stanza_id = await self._resolve_stanza_id(
            options.stanza_id if options else None
        )
        built = await build_newsletter_message_content(
            self._deps.content_options, content
        )
        node = _build_dispatch_node(
            newsletter_jid,
            stanza_id,
            built,
            None,
            options.additional_attributes if options else None,
        )
        result = await self._deps.publish_message_node(node)
        return WaNewsletterSendResult(
            id=result.id,
            timestamp_ms=result.timestamp_ms,
            upload=_to_upload_summary(built),
        )

    async def edit_message(
        self, newsletter_jid: str, parent_message_id: str, content: Any
    ) -> WaNewsletterSendResult:
        """Edit a previously-published newsletter message."""
        built = await build_newsletter_message_content(
            self._deps.content_options, content
        )
        if built.kind == "poll-creation":
            raise ValueError("newsletter poll creations cannot be edited")
        node = _build_dispatch_node(
            newsletter_jid, parent_message_id, built, parent_message_id, None
        )
        result = await self._deps.publish_message_node(node)
        return WaNewsletterSendResult(
            id=result.id,
            timestamp_ms=result.timestamp_ms,
            upload=_to_upload_summary(built),
        )

    async def react(self, input: WaNewsletterReactInput) -> dict[str, str]:
        """React (or clear the reaction) on a newsletter message."""
        stanza_id = await self._resolve_stanza_id(input.stanza_id)
        if input.revoke:
            node = build_newsletter_message_node(
                BuildNewsletterMessageInput(
                    kind=NEWSLETTER_MESSAGE_REACTION_REVOKE,
                    to=input.newsletter_jid,
                    id=stanza_id,
                    parent_message_server_id=input.parent_message_server_id,
                )
            )
        else:
            node = build_newsletter_message_node(
                BuildNewsletterMessageInput(
                    kind=NEWSLETTER_MESSAGE_REACTION,
                    to=input.newsletter_jid,
                    id=stanza_id,
                    parent_message_server_id=input.parent_message_server_id,
                    reaction_code=input.reaction_code,
                )
            )
        await self._deps.send_node(node)
        return {"stanzaId": stanza_id}

    async def revoke(self, input: WaNewsletterRevokeInput) -> dict[str, str]:
        """Revoke a previously-published newsletter message."""
        node = build_newsletter_message_node(
            BuildNewsletterMessageInput(
                kind=NEWSLETTER_MESSAGE_REVOKE,
                to=input.newsletter_jid,
                parent_message_id=input.original_message_id,
            )
        )
        result = await self._deps.publish_message_node(node)
        return {"stanzaId": result.id}

    async def vote_poll(self, input: WaNewsletterVotePollInput) -> dict[str, str]:
        """Cast a vote on a newsletter poll."""
        stanza_id = await self._resolve_stanza_id(input.stanza_id)
        await self._deps.send_node(
            build_newsletter_message_node(
                BuildNewsletterMessageInput(
                    kind=NEWSLETTER_MESSAGE_POLL_VOTE,
                    to=input.newsletter_jid,
                    id=stanza_id,
                    parent_message_server_id=input.parent_message_server_id,
                    votes=tuple(input.votes),
                    content_type=input.content_type,
                )
            )
        )
        return {"stanzaId": stanza_id}

    async def send_view_receipt(
        self, input: WaNewsletterViewReceiptInput
    ) -> dict[str, str]:
        """Send a view-receipt notification for a newsletter message."""
        stanza_id = await self._resolve_stanza_id(input.stanza_id)
        await self._deps.send_node(
            build_newsletter_view_receipt_node(
                BuildNewsletterViewReceiptInput(
                    to=input.newsletter_jid,
                    id=stanza_id,
                    item_server_ids=tuple(input.item_server_ids),
                )
            )
        )
        return {"stanzaId": stanza_id}

    async def fetch_messages(
        self,
        newsletter_jid: str,
        count: int,
        before: int | None = None,
        after: int | None = None,
        view_role: str | None = None,
    ) -> BinaryNode:
        """Fetch a page of newsletter messages."""
        return await self._require_query(
            "newsletter.fetch_messages",
            build_newsletter_messages_iq(
                BuildNewsletterMessagesInput(
                    newsletter_jid=newsletter_jid,
                    count=count,
                    before=before,
                    after=after,
                    view_role=view_role,
                )
            ),
            "fetchMessages",
        )

    async def fetch_message_updates(
        self,
        newsletter_jid: str,
        count: int,
        since: int | None = None,
        before: int | None = None,
        after: int | None = None,
    ) -> BinaryNode:
        """Fetch edits/reactions/poll updates for newsletter messages."""
        return await self._require_query(
            "newsletter.fetch_message_updates",
            build_newsletter_message_updates_iq(
                BuildNewsletterMessageUpdatesInput(
                    newsletter_jid=newsletter_jid,
                    count=count,
                    since=since,
                    before=before,
                    after=after,
                )
            ),
            "fetchMessageUpdates",
        )

    async def subscribe_live_updates(self, newsletter_jid: str) -> dict[str, int]:
        """Subscribe to live updates; returns the granted duration."""
        response = await self._require_query(
            "newsletter.subscribe_live_updates",
            build_newsletter_subscribe_live_updates_iq(newsletter_jid),
            "subscribeLiveUpdates",
        )
        live_updates = find_node_child(response, NEWSLETTER_LIVE_UPDATES_TAG)
        duration_attr = live_updates.attrs.get("duration") if live_updates else None
        try:
            parsed = int(duration_attr) if duration_attr is not None else -1
        except ValueError:
            parsed = -1
        if parsed < 30 or parsed > 600:
            raise ValueError(
                "newsletter subscribeLiveUpdates returned "
                f"invalid duration: {duration_attr}"
            )
        return {"durationSeconds": parsed}

    async def follow(self, newsletter_jid: str) -> None:
        """Follow the newsletter on the current account."""
        await ensure_tos_accepted(self._deps.mex, "consumer")
        await run_mex(
            self._deps.mex, "JoinNewsletter", {"newsletter_id": newsletter_jid}
        )

    async def unfollow(self, newsletter_jid: str) -> None:
        """Unfollow the newsletter on the current account."""
        await run_mex(
            self._deps.mex, "LeaveNewsletter", {"newsletter_id": newsletter_jid}
        )

    async def mute(self, input: WaNewsletterMuteInput) -> None:
        """Mute or unmute the newsletter."""
        mute_type = (
            NEWSLETTER_MUTE_TYPES["ADMIN_ACTIVITY"]
            if input.type == "admin"
            else NEWSLETTER_MUTE_TYPES["FOLLOWER_ACTIVITY"]
        )
        value = (
            NEWSLETTER_MUTE_VALUES["ON"]
            if input.mute
            else NEWSLETTER_MUTE_VALUES["OFF"]
        )
        await run_mex(
            self._deps.mex,
            "UpdateNewsletterUserSetting",
            {
                "input": {
                    "newsletter_id": input.newsletter_jid,
                    "type": mute_type,
                    "value": value,
                }
            },
        )


def create_messaging_ops(deps: WaNewsletterMessagingDeps) -> WaNewsletterMessagingOps:
    """Build the messaging operation set (mirrors ``createMessagingOps``)."""
    return WaNewsletterMessagingOps(deps)


__all__: list[str] = [
    "WaNewsletterMessagingDeps",
    "WaNewsletterMessagingOps",
    "create_messaging_ops",
]
