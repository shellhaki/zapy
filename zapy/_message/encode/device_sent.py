"""Device-sent message wrapping (mirrors ``src/message/encode/device-sent.ts``)."""

from __future__ import annotations

from zapy._message.encode.content import MessageDict


def wrap_device_sent_message(message: MessageDict, destination_jid: str) -> MessageDict:
    """Wrap an outbound message in a ``deviceSentMessage`` envelope."""
    if not isinstance(destination_jid, str) or destination_jid.strip() == "":
        raise ValueError("device sent destinationJid must be a non-empty string")
    if message.get("deviceSentMessage") is not None:
        return message
    root_context = message.get("messageContextInfo")
    if not isinstance(root_context, dict):
        nested = dict(message)
        nested["messageContextInfo"] = None
        return {
            "deviceSentMessage": {
                "destinationJid": destination_jid,
                "message": nested,
            }
        }
    nested = dict(message)
    nested["messageContextInfo"] = None
    return {
        "messageContextInfo": dict(root_context),
        "deviceSentMessage": {
            "destinationJid": destination_jid,
            "message": nested,
        },
    }


def unwrap_device_sent_message(message: MessageDict) -> MessageDict | None:
    """Merge a ``deviceSentMessage`` envelope back into a plain message."""
    outer = message.get("deviceSentMessage")
    nested = outer.get("message") if isinstance(outer, dict) else None
    if not isinstance(nested, dict):
        return None
    nested_context = nested.get("messageContextInfo")
    if not isinstance(nested_context, dict):
        nested_context = None
    root_context = message.get("messageContextInfo")
    if not isinstance(root_context, dict):
        root_context = None
    nested_secret = (
        nested_context.get("messageSecret") if nested_context is not None else None
    )
    root_secret = (
        root_context.get("messageSecret") if root_context is not None else None
    )
    nested_assoc = (
        nested_context.get("messageAssociation") if nested_context is not None else None
    )
    root_assoc = (
        root_context.get("messageAssociation") if root_context is not None else None
    )
    nested_thread = (
        nested_context.get("threadId") if nested_context is not None else None
    )
    root_thread = root_context.get("threadId") if root_context is not None else None
    nested_bot = (
        nested_context.get("botMetadata") if nested_context is not None else None
    )
    root_bot = root_context.get("botMetadata") if root_context is not None else None
    merged: MessageDict = dict(nested_context) if nested_context is not None else {}
    merged["messageSecret"] = (
        nested_secret if nested_secret is not None else root_secret
    )
    merged["messageAssociation"] = (
        nested_assoc if nested_assoc is not None else root_assoc
    )
    if root_context is not None and root_context.get("limitSharingV2") is not None:
        merged["limitSharingV2"] = root_context.get("limitSharingV2")
    elif (
        nested_context is not None and nested_context.get("limitSharingV2") is not None
    ):
        merged["limitSharingV2"] = nested_context.get("limitSharingV2")
    merged["threadId"] = (
        nested_thread
        if nested_thread is not None
        else (root_thread if root_thread is not None else [])
    )
    merged["botMetadata"] = nested_bot if nested_bot is not None else root_bot
    restored = dict(nested)
    restored["messageContextInfo"] = merged
    return restored
