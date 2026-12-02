"""Signal double-ratchet session state (mirrors ``src/signal/session/``).

Shared record shapes (from ``src/signal/types.ts``), the session constant
table (from ``src/signal/constants.ts``), and the JID/address helpers (from
``src/protocol/jid.ts``) used by the session submodules. Submodules import
from this package; this module imports no submodule so the package has no
import cycle. Raw protobuf chains/snapshots are kept as generated
``WAProto`` messages and decoded on demand, mirroring the ``Raw*`` aliases.
"""

from __future__ import annotations

from zapy._signal.types import (
    ParsedPreKeySignalMessage,
    ParsedSignalMessage,
    SignalAddress,
    SignalInitialExchangeInfo,
    SignalMessageKey,
    SignalPeer,
    SignalPreKeyBundle,
    SignalPreKeyBundleOneTimeKey,
    SignalPreKeyBundleSignedKey,
    SignalRecvChain,
    SignalSendChain,
    SignalSerializedKeyPair,
    SignalSessionRecord,
    SignalSessionSnapshot,
)

SIGNAL_VERSION: int = 3
SIGNAL_MAC_SIZE: int = 8
MAX_PREV_SESSIONS: int = 40
MAX_TRACKED_RECV_CHAINS: int = 4
MAX_UNUSED_KEYS: int = 2000
FUTURE_MESSAGES_MAX: int = 2000
MESSAGE_KEY_LABEL: bytes = b"\x01"
CHAIN_KEY_LABEL: bytes = b"\x02"
WHISPER_MESSAGE_KEYS_INFO: bytes = b"WhisperMessageKeys"
WHISPER_TEXT_INFO: bytes = b"WhisperText"
WHISPER_RATCHET_INFO: bytes = b"WhisperRatchet"
SIGNAL_PREFIX: bytes = bytes([0xFF]) * 32

_HOST_DOMAIN: str = "s.whatsapp.net"
_MAX_SAFE_INTEGER: int = 2**53 - 1


def signal_address_key(address: SignalAddress) -> str:
    """Stable ``user|server|device`` key for a Signal address."""
    server = address.server if address.server is not None else _HOST_DOMAIN
    return f"{address.user}|{server}|{address.device}"


def parse_signal_address_from_jid(jid: str) -> SignalAddress:
    """Parse a JID into a Signal-style address; device is 0 without ``:device``."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    colon_index = jid.find(":")
    server = jid[at_index + 1 :]
    if colon_index == -1 or colon_index > at_index:
        return SignalAddress(user=jid[:at_index], device=0, server=server)
    if colon_index >= at_index - 1:
        raise ValueError(f"invalid jid device: {jid}")
    device = 0
    for char in jid[colon_index + 1 : at_index]:
        digit = ord(char) - 48
        if digit < 0 or digit > 9:
            raise ValueError(f"invalid jid device: {jid}")
        device = device * 10 + digit
        if device > _MAX_SAFE_INTEGER:
            raise ValueError(f"invalid jid device: {jid}")
    return SignalAddress(user=jid[:colon_index], device=device, server=server)


def normalize_device_jid(jid: str) -> str:
    """Return the JID in full device form (drops ``:0``, keeps other devices)."""
    address = parse_signal_address_from_jid(jid)
    server = address.server if address.server is not None else _HOST_DOMAIN
    if address.device == 0:
        return f"{address.user}@{server}"
    return f"{address.user}:{address.device}@{server}"


__all__ = [
    "CHAIN_KEY_LABEL",
    "FUTURE_MESSAGES_MAX",
    "MAX_PREV_SESSIONS",
    "MAX_TRACKED_RECV_CHAINS",
    "MAX_UNUSED_KEYS",
    "MESSAGE_KEY_LABEL",
    "SIGNAL_MAC_SIZE",
    "SIGNAL_PREFIX",
    "SIGNAL_VERSION",
    "WHISPER_MESSAGE_KEYS_INFO",
    "WHISPER_RATCHET_INFO",
    "WHISPER_TEXT_INFO",
    "ParsedPreKeySignalMessage",
    "ParsedSignalMessage",
    "SignalAddress",
    "SignalInitialExchangeInfo",
    "SignalMessageKey",
    "SignalPeer",
    "SignalPreKeyBundle",
    "SignalPreKeyBundleOneTimeKey",
    "SignalPreKeyBundleSignedKey",
    "SignalRecvChain",
    "SignalSendChain",
    "SignalSerializedKeyPair",
    "SignalSessionRecord",
    "SignalSessionSnapshot",
    "normalize_device_jid",
    "parse_signal_address_from_jid",
    "signal_address_key",
]
