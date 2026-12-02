"""Status coordinator (mirrors ``WaStatusCoordinator``).

Publishes status broadcasts: distribution privacy, per-contact mute, send,
and revoke. Send rewrites a bare ``conversation`` payload into an
``extended_text_message`` the way the phone expects for status.
"""

from __future__ import annotations

import copy
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from zapy._client.coordinators.broadcast_list import WaAppStateMutationsLike

# Verbatim ``src/protocol/defaults.ts`` (lands with the protocol layer).
STATUS_BROADCAST_JID: str = "status@broadcast"

# Verbatim ``proto.Message.ProtocolMessage.Type.REVOKE``.
PROTOCOL_MESSAGE_TYPE_REVOKE: int = 1


@dataclass(frozen=True, slots=True)
class WaSendStatusInput:
    """Status send: content, recipients, and distribution setting."""

    content: object = None
    recipients: tuple[str, ...] = ()
    status_setting: object = None
    options: object = None


@dataclass(frozen=True, slots=True)
class WaRevokeStatusInput:
    """Status revoke: original message id plus recipients and setting."""

    message_id: str = ""
    recipients: tuple[str, ...] = ()
    status_setting: object = None
    options: object = None


class WaStatusCoordinator(Protocol):
    """Status-broadcast surface: privacy, mute, send, and revoke."""

    async def set_privacy(self, input: object) -> None: ...
    async def set_user_muted(self, jid: str, muted: bool) -> None: ...
    async def send(self, input: WaSendStatusInput) -> object: ...
    async def revoke_status(self, input: WaRevokeStatusInput) -> object: ...


def create_status_coordinator(
    *,
    app_state_mutations: WaAppStateMutationsLike,
    build_message_content: Callable[[object], Awaitable[Any]],
    publish_status_message: Callable[..., Awaitable[Any]],
) -> WaStatusCoordinator:
    """Build a status coordinator from its dependencies."""

    class _Coordinator:
        async def set_privacy(self, input: object) -> None:
            await app_state_mutations.set_status_privacy(input)

        async def set_user_muted(self, jid: str, muted: bool) -> None:
            await app_state_mutations.set_user_status_mute(jid, muted)

        async def send(self, input: WaSendStatusInput) -> object:
            built = await build_message_content(input.content)
            if isinstance(built, Mapping):
                message = dict(built["message"])
            else:
                message = dict(built.message)
            if message.get("conversation") and not message.get("extendedTextMessage"):
                message = {
                    **message,
                    "conversation": None,
                    "extendedTextMessage": {"text": message["conversation"]},
                }
            upload = (
                built.get("upload")
                if isinstance(built, Mapping)
                else getattr(built, "upload", None)
            )
            published = await publish_status_message(
                message=message,
                recipients=input.recipients,
                status_setting=input.status_setting,
                options=input.options,
            )
            if upload is None:
                return published
            return _with_upload(published, upload)

        async def revoke_status(self, input: WaRevokeStatusInput) -> object:
            message = {
                "protocolMessage": {
                    "type": PROTOCOL_MESSAGE_TYPE_REVOKE,
                    "key": {
                        "remoteJid": STATUS_BROADCAST_JID,
                        "fromMe": True,
                        "id": input.message_id,
                    },
                }
            }
            return await publish_status_message(
                message=message,
                recipients=input.recipients,
                status_setting=input.status_setting,
                options=input.options,
            )

    return _Coordinator()


def _with_upload(published: Any, upload: Any) -> Any:
    """Spread-merge ``upload`` into a publish result (mirrors ``{...}``)."""
    if isinstance(published, Mapping):
        return {**published, "upload": upload}
    merged = copy.copy(published)
    merged.upload = upload
    return merged


__all__ = [
    "PROTOCOL_MESSAGE_TYPE_REVOKE",
    "STATUS_BROADCAST_JID",
    "WaRevokeStatusInput",
    "WaSendStatusInput",
    "WaStatusCoordinator",
    "create_status_coordinator",
]
