"""Noise protocol constants (copied verbatim from the oracle)."""

from __future__ import annotations

WA_PROTO_HEADER: bytes = bytes([87, 65, 6, 3])
NOISE_XX_NAME: bytes = "Noise_XX_25519_AESGCM_SHA256\0\0\0\0".encode("utf-8")
NOISE_IK_NAME: bytes = "Noise_IK_25519_AESGCM_SHA256\0\0\0\0".encode("utf-8")
NOISE_XX_FALLBACK_NAME: bytes = "Noise_XXfallback_25519_AESGCM_SHA256".encode("utf-8")
ROOT_CA_SERIAL: int = 0
ROOT_CA_PUBLIC_KEY_HEX: str = (
    "142375574d0a587166aae71ebe516437c4a28b73e3695c6ce1f7f9545da8ee6b"
)
