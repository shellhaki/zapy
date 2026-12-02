"""Modular reduction over the field prime and the group order."""

from __future__ import annotations

from zapy._crypto.math.prime import FIELD_P, GROUP_L


def mod(value: int, modulus: int = FIELD_P) -> int:
    """Non-negative remainder (Python ``%`` already floors, matching the TS guard)."""
    return value % modulus


def mod_group(value: int) -> int:
    """Reduce modulo the ed25519 group order."""
    return value % GROUP_L
