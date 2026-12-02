"""Small collection helpers (mirrors the used parts of ``src/util/collections.ts``)."""

from __future__ import annotations

from collections.abc import Callable, Hashable, MutableMapping
from typing import TypeVar

K = TypeVar("K", bound=Hashable)
V = TypeVar("V")


def set_bounded_map_entry(
    mapping: MutableMapping[K, V],
    key: K,
    value: V,
    max_entries: int,
    on_evict: Callable[[K, V], None] | None = None,
) -> None:
    """Insert, refreshing recency; evict oldest entries past ``max_entries``."""
    if key in mapping:
        del mapping[key]
    mapping[key] = value
    for oldest in list(mapping.keys()):
        if len(mapping) <= max_entries:
            break
        evicted = mapping.pop(oldest)
        if on_evict is not None:
            on_evict(oldest, evicted)
