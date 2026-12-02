"""DER prefixes for native key import (copied verbatim from the oracle)."""

from __future__ import annotations

from zapy._util.bytes import hex_to_bytes

X25519_PKCS8_PREFIX: bytes = hex_to_bytes("302e020100300506032b656e04220420")
X25519_SPKI_PREFIX: bytes = hex_to_bytes("302a300506032b656e032100")
ED25519_PKCS8_PREFIX: bytes = hex_to_bytes("302e020100300506032b657004220420")
ED25519_SPKI_PREFIX: bytes = hex_to_bytes("302a300506032b6570032100")
