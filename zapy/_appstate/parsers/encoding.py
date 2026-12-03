"""App-state store row codecs (mirrors ``parsers/encoding.ts``).

The ``_as_*`` coercion helpers below are local mirrors of ``asNumber`` /
``asBytes`` / ``asString`` / ``asOptionalBytes`` from
``src/util/coercion.ts`` with the IDENTICAL error messages; they live here
(rather than ``zapy._util.coercion``) because that module does not expose
them yet. Keep the messages in sync if they are ever unified.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Any

from collections.abc import Sequence

from zapy._appstate.types import (
    WaAppStateCollectionVersion,
    WaAppStateSyncKey,
)
from zapy._proto import WAProto_pb2
from zapy._util.primitives import to_error

StoreRow = Mapping[str, Any]
"""One SQL result row (mirrors the ``StoreRow`` alias)."""

_MAX_SAFE_INTEGER = 2**53 - 1


def _row_get(row: StoreRow, key: str) -> Any:
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return None


def _as_number(value: object, field: str) -> int:
    """Coerce to a safe integer or throw ``ValueError`` like TS ``asNumber``."""
    if isinstance(value, bool):
        raise ValueError(f"invalid number value for {field}")
    if isinstance(value, int):
        numeric = value
    elif isinstance(value, float):
        if not math.isfinite(value) or int(value) != value:
            raise ValueError(f"invalid {field}: {value}")
        numeric = int(value)
    else:
        raise ValueError(f"invalid number value for {field}")
    if abs(numeric) > _MAX_SAFE_INTEGER:
        raise ValueError(f"invalid {field}: {value}")
    return numeric


def _as_string(value: object, field: str) -> str:
    """Require ``str`` or throw ``ValueError`` like TS ``asString``."""
    if not isinstance(value, str):
        raise ValueError(f"invalid string value for {field}")
    return value


def _as_bytes(value: object, field: str) -> bytes:
    """Coerce bytes-like to ``bytes`` or throw like TS ``asBytes``."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise ValueError(f"invalid bytes value for {field}")


def _as_optional_bytes(value: object, field: str) -> bytes | None:
    """``None`` stays ``None``; otherwise :func:`_as_bytes`."""
    if value is None:
        return None
    return _as_bytes(value, field)


def encode_app_state_fingerprint(fingerprint: Any | None) -> bytes | None:
    """Serialize a sync key fingerprint to protobuf bytes, ``None`` when absent."""
    if fingerprint is None:
        return None
    if isinstance(fingerprint, Mapping):
        message = WAProto_pb2.Message.AppStateSyncKeyFingerprint(**dict(fingerprint))
    else:
        message = WAProto_pb2.Message.AppStateSyncKeyFingerprint()
        message.CopyFrom(fingerprint)
    return bytes(message.SerializeToString())


def decode_app_state_fingerprint(raw: Any) -> Any | None:
    """Inverse of :func:`encode_app_state_fingerprint`; throws on malformed input."""
    raw_bytes = _as_optional_bytes(raw, "appstate_sync_keys.fingerprint")
    if raw_bytes is None:
        return None
    try:
        return WAProto_pb2.Message.AppStateSyncKeyFingerprint.FromString(raw_bytes)
    except Exception as error:
        raise ValueError(
            "invalid appstate_sync_keys.fingerprint protobuf payload: "
            f"{to_error(error)}"
        ) from None


def decode_app_state_sync_keys(rows: Sequence[StoreRow]) -> list[WaAppStateSyncKey]:
    """Decode app-state sync-key SQL rows into :class:`WaAppStateSyncKey` records."""
    decoded: list[WaAppStateSyncKey] = []
    for row in rows:
        decoded.append(
            WaAppStateSyncKey(
                key_id=_as_bytes(_row_get(row, "key_id"), "appstate_sync_keys.key_id"),
                key_data=_as_bytes(
                    _row_get(row, "key_data"), "appstate_sync_keys.key_data"
                ),
                timestamp=_as_number(
                    _row_get(row, "timestamp"), "appstate_sync_keys.timestamp"
                ),
                fingerprint=decode_app_state_fingerprint(_row_get(row, "fingerprint")),
            )
        )
    return decoded


def decode_app_state_collections(
    version_rows: Sequence[StoreRow],
    value_rows: Sequence[StoreRow],
) -> dict[str, WaAppStateCollectionVersion]:
    """Join collection-version and index-value SQL rows into the ``collections``
    shape used by the in-memory app-state store."""
    value_map_by_collection: dict[str, dict[str, bytes]] = {}
    for row in value_rows:
        collection = _as_string(
            _row_get(row, "collection"), "appstate_collection_index_values.collection"
        )
        by_index = value_map_by_collection.get(collection)
        if by_index is None:
            by_index = {}
            value_map_by_collection[collection] = by_index
        by_index[
            _as_string(
                _row_get(row, "index_mac_hex"),
                "appstate_collection_index_values.index_mac_hex",
            )
        ] = _as_bytes(
            _row_get(row, "value_mac"), "appstate_collection_index_values.value_mac"
        )

    collections: dict[str, WaAppStateCollectionVersion] = {}
    for row in version_rows:
        collection = _as_string(
            _row_get(row, "collection"), "appstate_collection_versions.collection"
        )
        collections[collection] = WaAppStateCollectionVersion(
            version=_as_number(
                _row_get(row, "version"), "appstate_collection_versions.version"
            ),
            hash=_as_bytes(_row_get(row, "hash"), "appstate_collection_versions.hash"),
            index_value_map=value_map_by_collection.get(collection, {}),
        )
    return collections
