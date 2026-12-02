"""Ed25519 sign/verify backed by ``cryptography`` (sync, like the TS native path)."""

from __future__ import annotations

import logging

from cryptography.exceptions import InvalidKey, InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from zapy._crypto.curves.types import SignalKeyPair
from zapy._util.bytes import assert_byte_length

logger = logging.getLogger("zapy._crypto.ed25519")


class Ed25519:
    """Ed25519 sign/verify. All operations are synchronous (fast, no thread pool)."""

    @staticmethod
    def generate_key_pair() -> SignalKeyPair:
        """Generate a fresh Ed25519 key pair."""
        private = Ed25519PrivateKey.generate()
        public = private.public_key()
        return SignalKeyPair(
            pub_key=public.public_bytes(Encoding.Raw, PublicFormat.Raw),
            priv_key=private.private_bytes(
                Encoding.Raw, PrivateFormat.Raw, NoEncryption()
            ),
        )

    @staticmethod
    def sign(message: bytes | bytearray, priv_key: bytes | bytearray) -> bytes:
        """Sign ``message`` with a 32-byte private key. Returns a 64-byte signature."""
        raw = bytes(priv_key)
        assert_byte_length(raw, 32, "ed25519 private key must be 32 bytes")
        return Ed25519PrivateKey.from_private_bytes(raw).sign(bytes(message))

    @staticmethod
    def verify(
        message: bytes | bytearray,
        signature: bytes | bytearray,
        pub_key: bytes | bytearray,
    ) -> bool:
        """Verify a signature. Returns ``False`` instead of throwing on failure."""
        public_raw = bytes(pub_key)
        assert_byte_length(public_raw, 32, "ed25519 public key must be 32 bytes")
        try:
            public = Ed25519PublicKey.from_public_bytes(public_raw)
            public.verify(bytes(signature), bytes(message))
        except (InvalidSignature, InvalidKey, ValueError):
            return False
        return True
