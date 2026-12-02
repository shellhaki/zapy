"""Signal protocol constants (mirrors ``src/signal/constants.ts``).

Copied verbatim from the oracle; the byte labels feed HKDF key derivation,
so any change breaks wire compatibility.
"""

from __future__ import annotations

SIGNAL_VERSION: int = 3
SIGNAL_GROUP_VERSION: int = 3
SIGNAL_MAC_SIZE: int = 8
MAX_PREV_SESSIONS: int = 40
MAX_UNUSED_KEYS: int = 2_000
FUTURE_MESSAGES_MAX: int = 2_000
SENDER_KEY_FUTURE_MESSAGES_MAX: int = 20_000
MESSAGE_KEY_LABEL: bytes = bytes([1])
CHAIN_KEY_LABEL: bytes = bytes([2])
WHISPER_GROUP_INFO: bytes = "WhisperGroup".encode("utf-8")
WHISPER_MESSAGE_KEYS_INFO: bytes = "WhisperMessageKeys".encode("utf-8")
WHISPER_TEXT_INFO: bytes = "WhisperText".encode("utf-8")
WHISPER_RATCHET_INFO: bytes = "WhisperRatchet".encode("utf-8")
SIGNAL_PREFIX: bytes = bytes([0xFF]) * 32
