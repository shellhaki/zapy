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

# Verbatim from ``src/protocol/defaults.ts`` (the full ``WA_DEFAULTS`` table
# lands with the protocol layer).
CONNECT_TIMEOUT_MS: int = 10_000
