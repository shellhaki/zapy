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

from typing import Any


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
