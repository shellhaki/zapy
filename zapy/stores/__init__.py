"""Public persistent stores (mirrors ``@zapo-js/store-sqlite``-style backends).

One store object backs all domains by default; pass per-domain stores to
override individual domains (mirrors ``createStore({backends, providers})``).

Example:
    >>> from zapy.stores import MemoryStore, SqliteStore, JsonFileStore
    >>> isinstance(MemoryStore(), MemoryStore)
    True
"""

from __future__ import annotations

from zapy.stores.base import (
    CACHE_BACKEND_DOMAINS,
    STORE_BACKEND_DOMAINS,
    RecordMap,
    decode_jsonable,
    encode_jsonable,
    is_user_jid,
    merge_contact_records,
    merge_privacy_token_record,
    pick_active_sync_key,
    replace_record_field,
    to_wa_backend,
    utcnow_ms,
    validate_ttl_ms,
)
from zapy.stores.json_file import JsonFileStore
from zapy.stores.memory import MemoryStore
from zapy.stores.sqlite import SqliteStore

__all__ = [
    "CACHE_BACKEND_DOMAINS",
    "STORE_BACKEND_DOMAINS",
    "JsonFileStore",
    "MemoryStore",
    "RecordMap",
    "SqliteStore",
    "decode_jsonable",
    "encode_jsonable",
    "is_user_jid",
    "merge_contact_records",
    "merge_privacy_token_record",
    "pick_active_sync_key",
    "replace_record_field",
    "to_wa_backend",
    "utcnow_ms",
    "validate_ttl_ms",
]
