# zapy purpose

Author: shellhaki
Status: spec

## What this is

`zapy` is a WhatsApp Web client library for Python, built for ease and performance.
It offers a simple `asyncio` API so a developer wiring up an AI agent can send
and receive messages in under 10 lines.

## Why it exists

Python developers building AI agents need a WhatsApp client that feels native:
no second runtime, no leaked foreign idioms, fast enough to stay out of the way.

## Priorities, in order

1. **Protocol parity.** Byte-for-byte identical wire behavior to the reference implementation.
   A wrong byte means a banned session or a silent failure. There is no "close enough".
2. **Python ergonomics.** The public API feels native: `asyncio`, `snake_case`,
   frozen dataclasses with `slots`, decorator events. Foreign internals never leak out.

## Non-goals

- VoIP / calls, WAM telemetry, mobile registration flows, the MCP server package,
  the native crypto package. Not built unless the maintainer asks.
- Performance micro-optimizations from the reference (zero-copy tricks, scratch buffers,
  batched random pools). Behavior is matched, not the optimizations.
- A "better" protocol design. Only the public API surface is restructured.

## Who it serves

A Python developer wiring a message handler to an agent or LLM call, running
one `Client` per session, possibly several sessions per process.

The target experience (must keep working, verbatim):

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

## Lineage

Protocol behavior is developed against the `zapo-js` v1.12.2 implementation
(commit `702fefc7de5cab0eedd43a24fbeb359caf6160ef`). See `NOTICE`, `AGENTS.md`,
and `spec/plan.md` for the porting details.
