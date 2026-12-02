"""Keyed result merging for key-bundle fetches."""

from __future__ import annotations

from collections.abc import Callable
from typing import TypeVar

T = TypeVar("T")


def _merge_preferred_parsed_result(
    target: dict[str, T],
    key: str,
    next_value: T,
    is_preferred: Callable[[T], bool],
) -> None:
    """Store ``next_value`` unless the current entry is already preferred."""
    current = target.get(key)
    if current is None or not is_preferred(current):
        target[key] = next_value


def register_parsed_result_by_raw_and_canonical_key(
    parsed_by_raw_key: dict[str, T],
    parsed_by_canonical_key: dict[str, T],
    raw_key: str,
    canonical_key: str,
    result: T,
    is_preferred: Callable[[T], bool],
) -> None:
    """Index ``result`` under both the raw and the canonical JID.

    A bundle (preferred) overwrites an error envelope recorded earlier for
    the same user; an error never overwrites a bundle. This maps
    ``hosted.lid`` responses back to the requested ``lid`` JID.
    """
    _merge_preferred_parsed_result(parsed_by_raw_key, raw_key, result, is_preferred)
    _merge_preferred_parsed_result(
        parsed_by_canonical_key, canonical_key, result, is_preferred
    )
