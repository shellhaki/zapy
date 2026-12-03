"""Port of ``src/appstate/__tests__/appstate.test.ts``."""

from __future__ import annotations

from zapy._appstate.constants import WA_APP_STATE_COLLECTIONS
from zapy._appstate.types import WaAppStateSyncKey
from zapy._appstate.utils import key_epoch, parse_collection_name, pick_active_sync_key
from zapy._util.bytes import int_to_bytes


def test_appstate_utils_parse_names_key_metadata_and_active_ordering() -> None:
    assert (
        parse_collection_name(WA_APP_STATE_COLLECTIONS["REGULAR"])
        == WA_APP_STATE_COLLECTIONS["REGULAR"]
    )
    assert parse_collection_name("unknown") is None

    key_a = bytes([0, 2, 0, 0, 0, 1])
    key_b = bytes([0, 1, 0, 0, 0, 2])

    assert key_epoch(key_a) == 1

    active = pick_active_sync_key(
        [
            WaAppStateSyncKey(key_id=key_a, key_data=b"\x01", timestamp=1),
            WaAppStateSyncKey(key_id=key_b, key_data=b"\x02", timestamp=2),
        ]
    )
    assert active is not None
    assert active.key_id == key_b

    assert int_to_bytes(8, 0x1_0000_0002) == bytes([0, 0, 0, 1, 0, 0, 0, 2])
