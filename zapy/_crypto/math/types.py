"""Extended-point types for Edwards curve arithmetic."""

from __future__ import annotations

from dataclasses import dataclass, field

Fe = list[int]


def new_fe() -> Fe:
    """A zero 16-limb field element."""
    return [0] * 16


__all__ = ["ExtendedPoint", "Fe", "new_fe"]


@dataclass
class ExtendedPoint:
    """A point in extended coordinates. Mutable by design: ops write into ``out``."""

    x: Fe = field(default_factory=new_fe)
    y: Fe = field(default_factory=new_fe)
    z: Fe = field(default_factory=new_fe)
    t: Fe = field(default_factory=new_fe)
