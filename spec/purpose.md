# zapy purpose

Author: shellhaki
Status: spec
Upstream: `zapo-js` v1.12.2 at `702fefc7de5cab0eedd43a24fbeb359caf6160ef`

## What this is

`zapy` is a Python port of [`zapo`](https://github.com/vinikjkkj/zapo) (TypeScript, MIT).
It speaks the WhatsApp Web protocol exactly like `zapo-js`, through a Python-native API.

## Why port it

Python developers building AI agents have no faithful WhatsApp Web library.
They should send and receive messages in under 10 lines, without dropping
into TypeScript idioms or a second runtime.

## Priorities, in order

1. **Protocol parity.** Byte-for-byte identical wire behavior to the TS source.
   A wrong byte means a banned session or a silent failure. There is no "close enough".
2. **Python ergonomics.** The public API feels native: `asyncio`, `snake_case`,
   frozen dataclasses with `slots`, decorator events. TS internals never leak out.

## Non-goals

- VoIP / calls, WAM telemetry, mobile registration flows, the MCP server package,
  the native crypto package. Not built unless the maintainer asks.
- Performance micro-optimizations from TS (zero-copy tricks, scratch buffers,
  batched random pools). Behavior is ported, not the optimizations.
- A "better" protocol design. Only the public API surface is restructured.

## Who it serves

A Python developer wiring a message handler to an agent or LLM call, running
one `Client` per session, possibly several sessions per process.

The target experience (must work verbatim when the port is complete):

```python
from zapy import Client

client = Client()

@client.on("message")
async def on_message(msg):
    if msg.text == "ping":
        await msg.reply("pong")

client.run()
```

## Safety

Unofficial implementation of a Meta-owned protocol. The README must warn about
account-ban risk and recommend a dedicated number. No spam, bulk unsolicited
messaging, scraping, or abuse-control evasion features. No credentials, session
files, QR codes, phone numbers, or message content in git.
