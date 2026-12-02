"""Discovery-side newsletter operations (mirrors ``newsletter/discovery.ts``)."""

from __future__ import annotations


from zapy._client.newsletter.mex import WaNewsletterMexDeps, run_mex
from zapy._client.newsletter.parse import (
    parse_dehydrated_metadata,
    parse_directory_categories_preview,
    parse_directory_list,
    parse_directory_search,
    parse_domains_previewable,
    parse_newsletter_metadata,
    parse_recommended,
    parse_similar,
)
from zapy._client.newsletter.types import (
    NEWSLETTER_VIEW_ROLES,
    WaNewsletterDehydratedMetadata,
    WaNewsletterDirectoryCategoriesPreviewOptions,
    WaNewsletterDirectoryCategoryPreview,
    WaNewsletterDirectoryListOptions,
    WaNewsletterDirectoryResults,
    WaNewsletterDirectorySearchOptions,
    WaNewsletterFetchOptions,
    WaNewsletterMetadata,
    WaNewsletterRecommendedOptions,
    WaNewsletterSimilarOptions,
)


class WaNewsletterDiscoveryOps:
    """Discovery-side newsletter operations (lookup, search, recommendations)."""

    def __init__(self, deps: WaNewsletterMexDeps) -> None:
        self._deps = deps

    async def _fetch_metadata(
        self, key: str, key_type: str, opts: WaNewsletterFetchOptions | None
    ) -> WaNewsletterMetadata:
        view_role = opts.view_role if opts else NEWSLETTER_VIEW_ROLES["SUBSCRIBER"]
        if opts and opts.fetch_full_image is not None:
            fetch_full_image = opts.fetch_full_image
        else:
            fetch_full_image = key_type != "INVITE"
        data = await run_mex(
            self._deps,
            "FetchNewsletter",
            {
                "input": {
                    "key": key,
                    "type": key_type,
                    "view_role": view_role,
                },
                "fetch_viewer_metadata": opts.fetch_viewer_metadata
                if opts and opts.fetch_viewer_metadata is not None
                else True,
                "fetch_full_image": fetch_full_image,
                "fetch_creation_time": opts.fetch_creation_time
                if opts and opts.fetch_creation_time is not None
                else True,
                "fetch_wamo_sub": opts.fetch_wamo_sub
                if opts and opts.fetch_wamo_sub is not None
                else False,
                "fetch_status_metadata": False,
                "fetch_pinned_messages": True,
            },
        )
        envelope = (data or {}).get("xwa2_newsletter")
        if not envelope:
            raise ValueError("newsletter fetch returned no envelope")
        return parse_newsletter_metadata(envelope)

    async def fetch(
        self, newsletter_jid: str, options: WaNewsletterFetchOptions | None = None
    ) -> WaNewsletterMetadata:
        """Fetch the full metadata for a newsletter by JID."""
        return await self._fetch_metadata(newsletter_jid, "JID", options)

    async def fetch_by_invite(
        self, invite_code: str, options: WaNewsletterFetchOptions | None = None
    ) -> WaNewsletterMetadata:
        """Fetch the full metadata for a newsletter by invite code."""
        return await self._fetch_metadata(invite_code, "INVITE", options)

    async def list_subscribed(
        self, fetch_wamo_sub: bool = False
    ) -> tuple[WaNewsletterMetadata, ...]:
        """List newsletters the current account is subscribed to."""
        data = await run_mex(
            self._deps,
            "FetchAllNewslettersMetadata",
            {"fetch_wamo_sub": fetch_wamo_sub, "fetch_status_metadata": False},
        )
        return tuple(
            parse_newsletter_metadata(item)
            for item in (data or {}).get("xwa2_newsletter_subscribed") or []
            if isinstance(item, dict)
        )

    async def search_directory(
        self, options: WaNewsletterDirectorySearchOptions | None = None
    ) -> WaNewsletterDirectoryResults:
        """Search the public newsletter directory by text/categories."""
        data = await run_mex(
            self._deps,
            "FetchNewsletterDirectorySearchResults",
            {
                "input": {
                    "search_text": options.search_text if options else "",
                    "categories": list(options.categories) if options else [],
                    "limit": options.limit if options else 100,
                    "start_cursor": options.start_cursor if options else None,
                },
                "fetch_status_metadata": False,
            },
        )
        return parse_directory_search(data)

    async def fetch_recommended(
        self, options: WaNewsletterRecommendedOptions | None = None
    ) -> tuple[WaNewsletterMetadata, ...]:
        """List newsletters recommended for the current account."""
        data = await run_mex(
            self._deps,
            "FetchRecommendedNewsletters",
            {
                "input": {
                    "limit": options.limit if options else 25,
                    "country_codes": list(options.country_codes) if options else [],
                },
                "fetch_status_metadata": False,
            },
        )
        return parse_recommended(data)

    async def fetch_similar(
        self,
        newsletter_jid: str,
        options: WaNewsletterSimilarOptions | None = None,
    ) -> tuple[WaNewsletterMetadata, ...]:
        """List newsletters similar to ``newsletter_jid``."""
        data = await run_mex(
            self._deps,
            "FetchSimilarNewsletters",
            {
                "input": {
                    "newsletter_id": newsletter_jid,
                    "limit": options.limit if options else 10,
                    "country_codes": list(options.country_codes) if options else [],
                },
                "fetch_status_metadata": False,
            },
        )
        return parse_similar(data)

    async def fetch_directory_list(
        self, options: WaNewsletterDirectoryListOptions
    ) -> WaNewsletterDirectoryResults:
        """Fetch the paged directory listing scoped by country/category."""
        data = await run_mex(
            self._deps,
            "FetchNewsletterDirectoryList",
            {
                "input": {
                    "view": options.view,
                    "filters": {
                        "country_codes": list(options.country_codes),
                        "categories": list(options.categories),
                    },
                    "limit": options.limit,
                    "start_cursor": options.start_cursor,
                },
                "fetch_status_metadata": False,
            },
        )
        return parse_directory_list(data)

    async def fetch_directory_categories_preview(
        self, options: WaNewsletterDirectoryCategoriesPreviewOptions
    ) -> tuple[WaNewsletterDirectoryCategoryPreview, ...]:
        """Fetch preview cards for the directory categories carousel."""
        data = await run_mex(
            self._deps,
            "FetchNewsletterDirectoryCategoriesPreview",
            {
                "input": {
                    "categories": list(options.categories),
                    "country_code": options.country_code,
                    "per_category_limit": options.per_category_limit,
                },
                "fetch_status_metadata": False,
            },
        )
        return parse_directory_categories_preview(data)

    async def fetch_is_domain_previewable(self, domains: list[str]) -> dict[str, bool]:
        """Resolve which of the given URL domains support link previews."""
        data = await run_mex(
            self._deps, "FetchNewsletterIsDomainPreviewable", {"url_domains": domains}
        )
        return parse_domains_previewable(data)

    async def fetch_dehydrated(
        self,
        key_or_invite: str,
        view_role: str = "SUBSCRIBER",
        fetch_wamo_sub: bool = False,
    ) -> WaNewsletterDehydratedMetadata:
        """Lightweight metadata fetch (no full image / followers)."""
        is_jid = key_or_invite.endswith("@newsletter")
        data = await run_mex(
            self._deps,
            "FetchNewsletterDehydrated",
            {
                "input": {
                    "key": key_or_invite,
                    "type": "JID" if is_jid else "INVITE",
                    "view_role": view_role,
                },
                "fetch_wamo_sub": fetch_wamo_sub,
                "fetch_pinned_messages": True,
            },
        )
        return parse_dehydrated_metadata(data)


def create_discovery_ops(deps: WaNewsletterMexDeps) -> WaNewsletterDiscoveryOps:
    """Build the discovery operation set (mirrors ``createDiscoveryOps``)."""
    return WaNewsletterDiscoveryOps(deps)


__all__: list[str] = ["WaNewsletterDiscoveryOps", "create_discovery_ops"]
