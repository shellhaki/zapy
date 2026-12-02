"""Newsletter mex transport + TOS auto-accept (mirrors ``newsletter/mex.ts``).

TOS node constructors are reused from
``zapy._transport.node.builders.tos`` (owned by the transport worker).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from zapy._infra.log import Logger
from zapy._transport.node.builders.tos import (
    WaTosNoticeState,
    WaTosQueryResult,
    build_tos_query_iq,
    build_tos_update_iq,
    parse_tos_query_response,
)
from zapy._transport.types import BinaryNode
from zapy._util.primitives import to_error

WaNewsletterTosKind = Literal["creation", "consumer", "admin_invite"]

__all__ = [
    "WaNewsletterMexDeps",
    "WaNewsletterTosKind",
    "WaTosNoticeState",
    "WaTosQueryResult",
    "build_tos_query_iq",
    "build_tos_update_iq",
    "ensure_tos_accepted",
    "parse_tos_query_response",
    "run_mex",
]


class WaMexQuerySocket(Protocol):
    """Structural mex socket (mirrors ``WaMexQuerySocket``)."""

    async def run_mex_query(
        self, op_key: str, variables: dict[str, Any]
    ) -> Any | None: ...


@dataclass(frozen=True, slots=True)
class WaNewsletterMexDeps:
    """Dependencies shared by every newsletter operation set."""

    mex_socket: WaMexQuerySocket
    logger: Logger
    query_with_context: (
        Callable[[str, BinaryNode, int | None], Awaitable[BinaryNode]] | None
    ) = None
    get_ab_prop_string: Callable[[str], str] | None = None


async def run_mex(
    deps: WaNewsletterMexDeps, op_key: str, variables: dict[str, Any]
) -> Any | None:
    """Run one mex query (mirrors ``runMex``)."""
    return await deps.mex_socket.run_mex_query(op_key, variables)


def _resolve_tos_id(deps: WaNewsletterMexDeps, kind: str) -> str | None:
    if deps.get_ab_prop_string is None:
        return None
    prop_name = (
        "newsletter_creation_tos_id"
        if kind == "creation"
        else "newsletter_tos_notice_id"
        if kind == "consumer"
        else "newsletter_admin_invite_tos_id"
    )
    notice_id = deps.get_ab_prop_string(prop_name)
    return notice_id if notice_id else None


async def ensure_tos_accepted(deps: WaNewsletterMexDeps, kind: str) -> None:
    """Auto-accept the TOS notice for ``kind`` (mirrors ``ensureTosAccepted``)."""
    notice_id = _resolve_tos_id(deps, kind)
    if not notice_id or deps.query_with_context is None:
        return
    try:
        response = await deps.query_with_context(
            "newsletter.query_tos", build_tos_query_iq([notice_id]), None
        )
        parsed = parse_tos_query_response(response)
        if any(entry.id == notice_id and entry.accepted for entry in parsed.notices):
            return
        await deps.query_with_context(
            "newsletter.accept_tos", build_tos_update_iq([notice_id]), None
        )
    except Exception as error:
        deps.logger.warn(
            "newsletter tos auto-accept failed",
            {"kind": kind, "noticeId": notice_id, "message": str(to_error(error))},
        )
