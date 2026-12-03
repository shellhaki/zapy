# Introduction

**zapy is a WhatsApp client library for Python — easy and performant.**

One `Client`, decorator handlers, quoted replies in one call. Sessions,
reconnects, and retries are handled inside; the transport is `asyncio`
end to end with no threads and no heavyweight dependencies.

```python
from zapy import Client

client = Client()  # SQLite session in ./.zapy/, QR pairing on first run

@client.on("message")
async def on_message(msg):
    if msg.text == "ping":
        await msg.reply("pong")

client.run()
```

## Why zapy?

- **Easy** — zero-config start, plain dataclass payloads, JIDs or phone
  numbers everywhere, media as paths/`bytes`/file-likes.
- **Performant** — binary Noise transport, bounded caches, one writer
  queue; multi-session safe with no globals.
- **Complete** — text, media, reactions, polls, groups, newsletters,
  presence, receipts, app-state sync, and multi-device Signal
  encryption, with SQLite/JSON/memory persistence.
- **Verified** — 1200+ unit tests on golden vectors plus live
  fake-server integration (pairing, send/receive, retry, groups).

## Where to go next

- New here? [Quickstart](quickstart.md) pairs your first session in
  about five minutes.
- [Authentication](authentication.md) — QR vs link code, sessions,
  stores, re-pairing.
- [Sending messages](messages.md) · [Media](media.md) ·
  [Stores](stores.md) · [Events](events.md).
- API reference: [Client](api/client.md) · [Events](api/events.md) ·
  [Stores](api/stores.md) · [Errors](api/errors.md).

> Unofficial implementation of a Meta-owned protocol. Accounts used for
> testing can be banned — use a dedicated number.
