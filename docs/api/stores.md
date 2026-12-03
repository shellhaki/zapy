# Stores API

```python
from zapy.stores import JsonFileStore, MemoryStore, SqliteStore
```

| Class | Purpose |
|---|---|
| `SqliteStore(path, *, retry_ttl_ms=…, group_metadata_ttl_ms=…, chat_metadata_ttl_ms=…, device_list_ttl_ms=…, message_secret_ttl_ms=…, auth=None, signal=None, pre_key=None, session=None, identity=None, sender_key=None, app_state=None)` | durable single-file backend; per-domain overrides accepted |
| `JsonFileStore(path)` | inspectable file backend |
| `MemoryStore()` | in-process backend (tests, throwaways) |

One store object backs all domains by default; pass per-domain stores
to the `SqliteStore` keywords (or implement the `WaStore` contract
surface yourself) for advanced setups. The `.path` attribute reports
the backing file for the file stores.
