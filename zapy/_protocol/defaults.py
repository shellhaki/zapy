"""Well-known server names (subset of ``WA_DEFAULTS`` needed by the codec).

Copied verbatim from the oracle's ``src/protocol/defaults.ts``. The full
defaults table (timeouts, versions, …) arrives with the protocol layer.
"""

from __future__ import annotations

HOST_DOMAIN: str = "s.whatsapp.net"
GROUP_SERVER: str = "g.us"
BROADCAST_SERVER: str = "broadcast"
LID_SERVER: str = "lid"
HOSTED_SERVER: str = "hosted"
HOSTED_LID_SERVER: str = "hosted.lid"
MSGR_SERVER: str = "msgr"
INTEROP_SERVER: str = "interop"
NEWSLETTER_SERVER: str = "newsletter"
BOT_SERVER: str = "bot"
STATUS_BROADCAST_JID: str = "status@broadcast"
HOSTED_DEVICE_ID: int = 99
DEVICE_BROWSER: str = "firefox"
QR_INITIAL_TTL_MS: int = 60_000
QR_ROTATION_TTL_MS: int = 20_000
PAIRING_CODE_MAX_AGE_SECONDS: int = 180
PAIRING_CODE_MAX_PRIMARY_HELLOS: int = 3

# Verbatim from ``src/protocol/defaults.ts`` (the full ``WA_DEFAULTS`` table
# lands with the protocol layer).
CONNECT_TIMEOUT_MS: int = 10_000
NODE_QUERY_TIMEOUT_MS: int = 15_000
IQ_TIMEOUT_MS: int = 15_000
HEALTH_CHECK_INTERVAL_MS: int = 15_000
DEAD_SOCKET_TIMEOUT_MS: int = 20_000
NOISE_RESUME_FAILURES_BEFORE_FULL_HANDSHAKE: int = 1
CHAT_SOCKET_URLS: tuple[str, ...] = (
    "wss://web.whatsapp.com/ws/chat",
    "wss://web.whatsapp.com:5222/ws/chat",
)
