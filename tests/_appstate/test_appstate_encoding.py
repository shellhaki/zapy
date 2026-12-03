"""Port of ``src/appstate/parsers/__tests__/encoding.test.ts``."""

from __future__ import annotations

import pytest

from zapy._appstate.parsers.encoding import (
    decode_app_state_collections,
    decode_app_state_fingerprint,
    decode_app_state_sync_keys,
    encode_app_state_fingerprint,
)


def test_appstate_sqlite_helper_encodes_decodes_sync_key_fingerprints() -> None:
    fingerprint = {"rawId": 10, "currentIndex": 1, "deviceIndexes": [2, 3]}

    encoded = encode_app_state_fingerprint(fingerprint)
    assert encoded

    decoded = decode_app_state_fingerprint(encoded)
    assert decoded is not None
    assert decoded.rawId == 10
    assert decode_app_state_fingerprint(None) is None

    with pytest.raises(
        ValueError, match=r"invalid appstate_sync_keys\.fingerprint protobuf payload"
    ):
        decode_app_state_fingerprint(b"\x01\x02\x03")


def test_appstate_sqlite_helper_decodes_sync_key_and_collection_rows() -> None:
    sync_keys = decode_app_state_sync_keys(
        [
            {
                "key_id": b"\x01\x02",
                "key_data": b"\x03\x04",
                "timestamp": 10,
                "fingerprint": None,
            }
        ]
    )

    assert len(sync_keys) == 1
    assert sync_keys[0].timestamp == 10

    collections = decode_app_state_collections(
        [{"collection": "regular", "version": 3, "hash": b"\x01\x01"}],
        [{"collection": "regular", "index_mac_hex": "ab", "value_mac": b"\x09"}],
    )

    assert collections["regular"] is not None
    assert collections["regular"].version == 3
    assert collections["regular"].index_value_map["ab"] == b"\x09"
