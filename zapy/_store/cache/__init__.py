"""In-process read-through caches (mirrors ``src/store/cache/``).

Each cache wraps a persistent backend store with a bounded in-memory L1
(the sibling memory provider). Reads populate the L1; writes go to the
backend first and then the L1 (write-through), except privacy tokens which
invalidate instead so the backend's merged row stays authoritative.
"""

from __future__ import annotations

import asyncio
import inspect
import math
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Generic, TypeVar

K = TypeVar("K")
V = TypeVar("V")


def resolve_idle_sweep_period_ms(ttls_ms: Sequence[int | float]) -> int:
    """Sweep period shared by a set of idle TTLs: smallest ``ttl / 2`` in [1s, 60s]."""
    period_ms = 60_000
    for ttl_ms in ttls_ms:
        period_ms = min(period_ms, max(1_000, math.floor(ttl_ms / 2)))
    return period_ms


class IdleSweepClock:
    """Coarse clock for idle expiry: one timer tick runs every registered sweep.

    Wall-clock steps never move :attr:`tick`; only timer firings (or direct
    :meth:`advance` calls, which is how tests drive it deterministically) do.
    """

    def __init__(self, period_ms: int | float) -> None:
        self._period_ms = period_ms
        self._tick = 0
        self._sweeps: set[Callable[[int], None]] = set()
        self._timer: asyncio.TimerHandle | None = None

    @property
    def period_ms(self) -> int | float:
        """Milliseconds between ticks."""
        return self._period_ms

    @property
    def tick(self) -> int:
        """Ticks elapsed since construction."""
        return self._tick

    def register(self, sweep: Callable[[int], None]) -> Callable[[], None]:
        """Run ``sweep`` on every tick until the returned callable runs."""
        self._sweeps.add(sweep)
        self._ensure_timer()

        def unregister() -> None:
            self._sweeps.discard(sweep)
            if not self._sweeps:
                self._cancel_timer()

        return unregister

    def advance(self) -> None:
        """Perform one tick and run the sweeps (the timer callback body).

        With no registered sweeps there is no timer, so this is a no-op.
        """
        if not self._sweeps:
            return
        self._tick += 1
        for sweep in list(self._sweeps):
            sweep(self._tick)

    def _ensure_timer(self) -> None:
        if self._timer is not None or not self._sweeps:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._timer = loop.call_later(self._period_ms / 1000, self._on_timer)

    def _on_timer(self) -> None:
        self._timer = None
        self.advance()
        self._ensure_timer()

    def _cancel_timer(self) -> None:
        timer, self._timer = self._timer, None
        if timer is not None:
            timer.cancel()


@dataclass(frozen=True, slots=True)
class IdleExpiry:
    """Idle TTL for one L1: entries untouched for ``ttl_ms`` leave the cache."""

    clock: IdleSweepClock
    ttl_ms: int | float


class IdleExpiryIndex(Generic[K, V]):
    """Idle expiry plus LRU order for the entries of ``data``.

    A touch moves the key to the young end of the index and of ``data``,
    at most once per tick, so the sweep stops at the first live key. A key
    expires after ``ceil(ttl_ms / period_ms) + 1`` untouched ticks.
    """

    def __init__(self, data: dict[K, V], expiry: IdleExpiry) -> None:
        self._data = data
        self._clock = expiry.clock
        self._idle_ticks = math.ceil(expiry.ttl_ms / expiry.clock.period_ms) + 1
        self._touched_at: dict[K, int] = {}
        self._unregister = expiry.clock.register(self._sweep)

    def touch(self, key: K) -> None:
        """Mark ``key`` used at the current tick, refreshing its LRU position."""
        tick = self._clock.tick
        if self._touched_at.get(key) == tick:
            return
        self._touched_at.pop(key, None)
        self._touched_at[key] = tick
        if key in self._data:
            self._data[key] = self._data.pop(key)

    def delete(self, key: K) -> None:
        """Forget ``key`` (after a delete or cap eviction)."""
        self._touched_at.pop(key, None)

    def clear(self) -> None:
        """Forget every entry."""
        self._touched_at.clear()

    def detach(self) -> None:
        """Stop sweeping; the entries stay until the owner clears them."""
        self._unregister()

    def _sweep(self, tick: int) -> None:
        cutoff = tick - self._idle_ticks
        for key, touched_at in list(self._touched_at.items()):
            if touched_at > cutoff:
                break
            del self._touched_at[key]
            self._data.pop(key, None)


async def destroy_if_supported(value: Any) -> None:
    """Call ``value.destroy()`` when present, awaiting it when awaitable."""
    destroy = getattr(value, "destroy", None)
    if not callable(destroy):
        return
    result = destroy()
    if inspect.isawaitable(result):
        await result


__all__ = [
    "IdleExpiry",
    "IdleExpiryIndex",
    "IdleSweepClock",
    "destroy_if_supported",
    "resolve_idle_sweep_period_ms",
]
