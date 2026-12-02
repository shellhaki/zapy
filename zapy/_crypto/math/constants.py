"""Field and group constants for ed25519/curve25519."""

from __future__ import annotations

from zapy._crypto.math.fe import fe_from_big_int
from zapy._crypto.math.prime import FIELD_P, GROUP_L
from zapy._crypto.math.types import ExtendedPoint

__all__ = ["BASE_POINT", "FE_ONE", "FE_TWO_D", "FIELD_P", "GROUP_L", "IDENTITY_POINT"]

FE_TWO_D: list[int] = fe_from_big_int(
    16295367250680780974490674513165176452449235426866156013048779062215315747161
)

FE_ONE: list[int] = fe_from_big_int(1)

BASE_POINT: ExtendedPoint = ExtendedPoint(
    x=fe_from_big_int(
        15112221349535400772501151409588531511454012693041857206046113283949847762202
    ),
    y=fe_from_big_int(
        46316835694926478169428394003475163141307993866256225615783033603165251855960
    ),
    z=fe_from_big_int(1),
    t=fe_from_big_int(
        46827403850823179245072216630277197565144205554125654976674165829533817101731
    ),
)

IDENTITY_POINT: ExtendedPoint = ExtendedPoint(
    x=fe_from_big_int(0),
    y=fe_from_big_int(1),
    z=fe_from_big_int(1),
    t=fe_from_big_int(0),
)
