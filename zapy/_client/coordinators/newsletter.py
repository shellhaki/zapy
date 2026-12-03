"""Newsletter coordinator (mirrors ``WaNewsletterCoordinator``).

Combines the discovery, admin, and messaging operation sets into one
surface. The operation constructors live in ``zapy._client.newsletter``,
which is not ported yet, so this module only merges already-built operation
objects: attributes resolve discovery-first, then admin, then messaging.

UNRESOLVED: ``parseNewsletterMetadata`` and the newsletter operation
constructors (``admin`` / ``discovery`` / ``messaging`` / ``mex``) belong to
the newsletter layer and are not re-exported here.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from zapy._client.newsletter.admin import create_admin_ops
from zapy._client.newsletter.content import BuildNewsletterContentOptions
from zapy._client.newsletter.discovery import create_discovery_ops
from zapy._client.newsletter.messaging import (
    WaNewsletterMessagingDeps,
    create_messaging_ops,
)
from zapy._client.newsletter.mex import WaNewsletterMexDeps


class _PendingMexSocket:
    """Placeholder MEX socket: raises only when a newsletter op runs."""

    def __init__(self, reason: str = "newsletter mex: not ported yet") -> None:
        self._reason = reason

    async def run_mex_query(self, op_key: str, variables: dict[str, Any]) -> Any | None:
        raise NotImplementedError(self._reason)


def create_newsletter_coordinator_from_options(
    options: Mapping[str, Any] | Any,
) -> WaNewsletterCoordinator:
    """Build the merged coordinator from oracle-style factory options.

    Mirrors the oracle ``createNewsletterCoordinator(options)`` call: builds
    the discovery, admin, and messaging operation sets from one options
    object. Accepts a mapping or an attribute object.
    """

    def _get(name: str, default: Any = None) -> Any:
        if isinstance(options, dict):
            return options.get(name, default)
        return getattr(options, name, default)

    logger = _get("logger")
    mex = WaNewsletterMexDeps(
        mex_socket=_get("mex_socket") or _PendingMexSocket(),
        logger=logger,
        query_with_context=_get("query_with_context"),
        get_ab_prop_string=_get("get_ab_prop_string"),
    )

    def _missing_encoder(content: dict[str, Any]) -> bytes:
        raise NotImplementedError(
            "newsletter content encoding (dict to proto) is not ported yet"
        )

    messaging_deps = WaNewsletterMessagingDeps(
        mex=mex,
        send_node=_get("send_node"),
        publish_message_node=_get("publish_message_node"),
        generate_stanza_id=_get("generate_stanza_id"),
        content_options=BuildNewsletterContentOptions(
            logger=logger,
            encode_message=_get("encode_message") or _missing_encoder,
            media_transfer=_get("media_transfer"),
            get_media_conn=_get("get_media_conn"),
            link_preview_resolver=_get("link_preview_resolver"),
        ),
        query_with_context=_get("query_with_context"),
    )
    return create_newsletter_coordinator(
        create_discovery_ops(mex),
        create_admin_ops(mex),
        create_messaging_ops(messaging_deps),
    )


class WaNewsletterCoordinator:
    """Merged newsletter surface: discovery + admin + messaging ops."""

    def __init__(self, *ops: object) -> None:
        self._ops = ops

    def __getattr__(self, name: str) -> Any:
        for ops in self._ops:
            value = getattr(ops, name, None)
            if value is not None:
                return value
        raise AttributeError(f"newsletter coordinator has no operation {name!r}")


def create_newsletter_coordinator(
    discovery_ops: object,
    admin_ops: object,
    messaging_ops: object,
) -> WaNewsletterCoordinator:
    """Merge the three newsletter operation sets into one coordinator."""
    return WaNewsletterCoordinator(discovery_ops, admin_ops, messaging_ops)


__all__ = ["WaNewsletterCoordinator", "create_newsletter_coordinator"]
