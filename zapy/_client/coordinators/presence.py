"""Presence coordinator (mirrors ``WaPresenceCoordinator``).

Broadcasts own presence, sends chatstate hints, and subscribes to peer
presence (attaching a receiver-mode privacy token for 1:1 chats).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Protocol

from zapy._transport.node.builders.chatstate import (
    BuildChatstateNodeInput,
    build_chatstate_node,
)
from zapy._transport.node.builders.presence import (
    BuildPresenceNodeInput,
    BuildPresenceSubscribeNodeInput,
    build_presence_node,
    build_presence_subscribe_node,
    is_group_jid,
)
from zapy._transport.types import BinaryNode


class WaPresenceCredentialsLike(Protocol):
    """Credentials surface read by the presence coordinator."""

    me_display_name: str | None


class WaPresenceCoordinator(Protocol):
    """Presence surface: broadcast own state, chatstate, and subscribe."""

    async def send(self, type: str | None = None) -> None: ...
    async def send_chatstate(
        self, jid: str, *, state: str, media: str | None = None
    ) -> None: ...
    async def subscribe(
        self,
        jid: str,
        *,
        name: str | None = None,
        context: str | None = None,
    ) -> None: ...


def create_presence_coordinator(
    *,
    send_node: Callable[[BinaryNode], Awaitable[None]],
    get_current_credentials: Callable[[], WaPresenceCredentialsLike | None],
    resolve_privacy_token_node: Callable[[str], Awaitable[BinaryNode | None]],
) -> WaPresenceCoordinator:
    """Build a presence coordinator from its node-send dependency."""

    class _Coordinator:
        async def send(self, type: str | None = None) -> None:
            credentials = get_current_credentials()
            await send_node(
                build_presence_node(
                    BuildPresenceNodeInput(
                        type=type,
                        name=credentials.me_display_name
                        if credentials is not None
                        else None,
                    )
                )
            )

        async def send_chatstate(
            self, jid: str, *, state: str, media: str | None = None
        ) -> None:
            await send_node(
                build_chatstate_node(
                    BuildChatstateNodeInput(jid=jid, state=state, media=media)
                )
            )

        async def subscribe(
            self,
            jid: str,
            *,
            name: str | None = None,
            context: str | None = None,
        ) -> None:
            privacy_token_node = (
                None if is_group_jid(jid) else await resolve_privacy_token_node(jid)
            )
            await send_node(
                build_presence_subscribe_node(
                    BuildPresenceSubscribeNodeInput(
                        jid=jid,
                        name=name,
                        context=context,
                        privacy_token_node=privacy_token_node,
                    )
                )
            )

    return _Coordinator()


__all__ = ["WaPresenceCoordinator", "create_presence_coordinator"]
