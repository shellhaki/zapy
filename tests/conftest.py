"""Shared fixtures for the crypto test suite."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

_VECTORS: dict[str, Any] = json.loads(
    (Path(__file__).parent / "vectors" / "crypto.json").read_text(encoding="utf-8")
)


@pytest.fixture(scope="session")
def crypto_vectors() -> dict[str, Any]:
    """Golden vectors from ``tools/gen_vectors/crypto.mjs`` (TS oracle)."""
    return _VECTORS
