# Stores

One store object backs every domain (auth, signal, sessions, messages,
retries, caches) by default. Advanced setups can override per domain.

## Backends

```python
from zapy.stores import JsonFileStore, MemoryStore, SqliteStore

Client(store=SqliteStore("/data/bot.sqlite"))  # durable, default shape
Client(store=JsonFileStore("/data/bot.json"))  # inspectable
Client(store=MemoryStore())                    # tests, throwaways
```

`SqliteStore(path)` creates parent directories and one table per
domain in a single file. TTLs for the cache domains default to the
memory backends' values and are tunable per constructor keyword
(`retry_ttl_ms`, `group_metadata_ttl_ms`, ...).

## Sessions

`Client(session="bot", store=...)` isolates credentials per name; the
default SQLite path embeds it (`./.zapy/<session>.sqlite`). Copy the
file to move a pairing; delete it to re-pair.

## Custom backends

Implement the `WaStore` contract surface (auth, signal, pre-key,
session, identity, sender-key, app-state, plus the cache/message
domains) and pass the object as `store=`. The factory adapts it; the
client never knows the difference.
