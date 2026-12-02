"""Newsletter client surface (mirrors ``src/client/newsletter/``)."""

from __future__ import annotations

from zapy._client.newsletter.admin import WaNewsletterAdminOps, create_admin_ops
from zapy._client.newsletter.content import (
    BuildNewsletterContentOptions,
    WaNewsletterBuiltContent,
    WaNewsletterMediaInput,
    WaNewsletterTextInput,
    WaNewsletterUploadInput,
    WaNewsletterUploadResult,
    build_newsletter_message_content,
    upload_newsletter_media,
)
from zapy._client.newsletter.discovery import (
    WaNewsletterDiscoveryOps,
    create_discovery_ops,
)
from zapy._client.newsletter.messaging import (
    WaNewsletterMessagingDeps,
    WaNewsletterMessagingOps,
    create_messaging_ops,
)
from zapy._client.newsletter.mex import (
    WaNewsletterMexDeps,
    WaNewsletterTosKind,
    ensure_tos_accepted,
    run_mex,
)
from zapy._client.newsletter.parse import (
    parse_admin_capabilities,
    parse_admin_info,
    parse_directory_list,
    parse_directory_search,
    parse_domains_previewable,
    parse_followers,
    parse_newsletter_metadata,
    parse_pending_invites,
    parse_poll_voters,
    parse_reaction_senders,
    parse_recommended,
    parse_similar,
)
from zapy._client.newsletter.types import (
    WaNewsletterCreateInput,
    WaNewsletterFetchOptions,
    WaNewsletterMetadata,
    WaNewsletterSendOptions,
    WaNewsletterUpdateInput,
)

__all__: list[str] = [
    "BuildNewsletterContentOptions",
    "WaNewsletterAdminOps",
    "WaNewsletterBuiltContent",
    "WaNewsletterCreateInput",
    "WaNewsletterDiscoveryOps",
    "WaNewsletterFetchOptions",
    "WaNewsletterMediaInput",
    "WaNewsletterMessagingDeps",
    "WaNewsletterMessagingOps",
    "WaNewsletterMetadata",
    "WaNewsletterMexDeps",
    "WaNewsletterSendOptions",
    "WaNewsletterTextInput",
    "WaNewsletterTosKind",
    "WaNewsletterUpdateInput",
    "WaNewsletterUploadInput",
    "WaNewsletterUploadResult",
    "build_newsletter_message_content",
    "create_admin_ops",
    "create_discovery_ops",
    "create_messaging_ops",
    "ensure_tos_accepted",
    "parse_admin_capabilities",
    "parse_admin_info",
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
    "run_mex",
    "upload_newsletter_media",
]
