"""Broadcast-list coordinator (mirrors ``WaBroadcastListCoordinator``).

Business-only: lists are backed by the ``BusinessBroadcastList`` app-state
schema; the server rejects the mutation IQs on regular accounts.
"""

from __future__ import annotations

import copy
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol


class WaAppStateMutationsLike(Protocol):
    """App-state mutation surface used by broadcast lists and status."""

    async def set_broadcast_list(self, input: object) -> None: ...
    async def remove_broadcast_list(self, id: str) -> None: ...
    async def set_status_privacy(self, input: object) -> None: ...
    async def set_user_status_mute(self, jid: str, muted: bool) -> None: ...


class WaMessageBuildResultLike(Protocol):
    """Message build output: proto payload plus optional media upload."""

    @property
    def message(self) -> object: ...
    @property
    def upload(self) -> object: ...


@dataclass(frozen=True, slots=True)
class WaSendBroadcastListMessageInput:
    """Broadcast send: list JID, content, recipients, and send options."""

    list_jid: str = ""
    content: object = None
    recipients: tuple[str, ...] = ()
    options: object = None


class WaBroadcastListCoordinator(Protocol):
    """Broadcast-list surface: define/remove lists and send into one."""

    async def set_list(self, input: object) -> None: ...
    async def remove_list(self, id: str) -> None: ...
    async def send(self, input: WaSendBroadcastListMessageInput) -> object: ...


def create_broadcast_list_coordinator(
    *,
    app_state_mutations: WaAppStateMutationsLike,
    build_message_content: Callable[[object], Awaitable[Any]],
    publish_broadcast_list_message: Callable[..., Awaitable[Any]],
) -> WaBroadcastListCoordinator:
    """Build a broadcast-list coordinator from its dependencies."""

    class _Coordinator:
        async def set_list(self, input: object) -> None:
            await app_state_mutations.set_broadcast_list(input)

        async def remove_list(self, id: str) -> None:
            await app_state_mutations.remove_broadcast_list(id)

        async def send(self, input: WaSendBroadcastListMessageInput) -> object:
            built = await build_message_content(input.content)
            if isinstance(built, Mapping):
                message = built["message"]
                upload = built.get("upload")
            else:
                message = built.message
                upload = getattr(built, "upload", None)
            published = await publish_broadcast_list_message(
                list_jid=input.list_jid,
                message=message,
                recipients=input.recipients,
                options=input.options,
            )
            if upload is None:
                return published
            return _with_upload(published, upload)

    return _Coordinator()


def _with_upload(published: Any, upload: Any) -> Any:
    """Spread-merge ``upload`` into a publish result (mirrors ``{...}``)."""
    if isinstance(published, Mapping):
        return {**published, "upload": upload}
    merged = copy.copy(published)
    merged.upload = upload
    return merged


__all__ = [
    "WaBroadcastListCoordinator",
    "WaMessageBuildResultLike",
    "WaSendBroadcastListMessageInput",
    "create_broadcast_list_coordinator",
]
