# Authentication

WhatsApp pairs companion devices once, then trusts stored credentials.
zapy supports both pairing methods and persists everything in a store.

## Sessions

`Client(session="default")` namespaces credentials. Each session gets
its own store (default: `./.zapy/<session>.sqlite`). Run one client per
session; several sessions can live in one process.

Delete the session file to forget it — the next run pairs fresh. Back
the file up to move pairing across machines.

!!! warning "Keep session files secret"
    They hold long-lived credentials. Never commit them. `.zapy/` and
    `*.sqlite` are gitignored.

## QR pairing (default)

The first `client.run()` / `await client.start()` prints a QR. Scan it
with **WhatsApp → Linked devices → Link a device**. A `"paired"` event
fires once; the linked identity is in its payload.

```python
@client.on("paired")
async def on_paired(update):
    print("paired as", update.me_jid)
```

## Pairing-code auth

For headless machines where scanning is awkward:

```python
await client.start()
code = await client.request_pairing_code("+15551234567")
print("enter on your phone:", code)  # WhatsApp > Linked devices
await client.wait_for("paired", timeout=300.0)
```

The number needs its country code. If the session is already linked,
requesting a code is unnecessary — just `start()` and go.

## Stores

Pass any store to `Client(store=...)`; one object backs all domains by
default:

| Store | Use for |
|---|---|
| `SqliteStore("auth.db")` (default) | durable single-file sessions |
| `JsonFileStore("auth.json")` | human-inspectable sessions |
| `MemoryStore()` | tests and throwaway sessions |

```python
from zapy import Client
from zapy.stores import SqliteStore

client = Client(session="bot", store=SqliteStore("/data/bot.sqlite"))
```

See [Stores](stores.md) for per-domain overrides and TTL tuning.
