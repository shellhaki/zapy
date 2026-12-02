"""Group sender-key records and constants (mirrors ``src/signal/group/``).

Shared record shapes live in :mod:`zapy._signal.types` (mirroring
``src/signal/types.ts``) and are re-exported here so existing imports keep
working.
"""

from __future__ import annotations

from zapy._signal.types import (
    SenderKeyDistributionRecord,
    SenderKeyRecord,
    SenderMessageKey,
    SignalAddress,
)

SIGNAL_GROUP_VERSION = 3
MAX_UNUSED_KEYS = 2_000
SENDER_KEY_FUTURE_MESSAGES_MAX = 20_000
MESSAGE_KEY_LABEL = bytes([1])
CHAIN_KEY_LABEL = bytes([2])
WHISPER_GROUP_INFO = "WhisperGroup".encode("utf-8")

__all__ = [
    "CHAIN_KEY_LABEL",
    "MAX_UNUSED_KEYS",
    "MESSAGE_KEY_LABEL",
    "SENDER_KEY_FUTURE_MESSAGES_MAX",
    "SIGNAL_GROUP_VERSION",
    "WHISPER_GROUP_INFO",
    "SenderKeyDistributionRecord",
    "SenderKeyRecord",
    "SenderMessageKey",
    "SignalAddress",
]
