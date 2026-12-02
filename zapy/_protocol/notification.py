"""Notification types (verbatim ``src/protocol/notification.ts``)."""

from __future__ import annotations

WA_NOTIFICATION_TYPES: dict[str, str] = {
    "GROUP": "w:gp2",
    "ENCRYPT": "encrypt",
    "DEVICES": "devices",
    "ACCOUNT_SYNC": "account_sync",
    "SERVER": "server",
    "REGISTRATION": "registration",
    "NEWSLETTER": "newsletter",
    "BUSINESS": "business",
    "PICTURE": "picture",
    "MEDIA_RETRY": "mediaretry",
    "PASSKEY_PROLOGUE_REQUEST": "passkey_prologue_request",
    "CRSC_CONTINUATION": "crsc_continuation",
}
