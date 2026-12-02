"""Field prime and group order.

Import-cycle leaf: ``fe`` needs ``FIELD_P`` while ``constants`` needs
``fe`` (mirroring ``constants.ts``, which imports from ``fe.ts``). Both
import the integers from here; ``constants`` re-exports them.
"""

from __future__ import annotations

FIELD_P: int = (1 << 255) - 19
GROUP_L: int = (1 << 252) + 27742317777372353535851937790883648493
