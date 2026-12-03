# `Client`

The whole public surface most apps need. Import from the top level:

```python
from zapy import Client
```

## Lifecycle

| Method | Purpose |
|---|---|
| `Client(session="default", store=None, *, store_path=None, on_qr=None)` | one instance per session; zero-config works |
| `await client.start()` | connect (pairs on first run); no-op when started |
| `client.run()` | `start()` then block until Ctrl+C |
| `await client.stop()` | disconnect gracefully |
| `async with Client() as client:` | start/stop as a context manager |
| `await client.wait_for(event, check=None, *, timeout=None)` | next matching payload (raises `TimeoutError`) |

Pairing: `await client.request_pairing_code("+15551234567")` returns an
8-character link code after `start()`; then
`await client.wait_for("paired", timeout=300.0)`.

## Sending

All return the message/stanza id. `to` accepts JIDs or bare phone
numbers.

| Method | Notes |
|---|---|
| `send_text(to, text, *, quote=None)` | `quote=` a `Message` to quote it |
| `send_image(to, source, *, caption=None)` | path, `bytes`, or file-like |
| `send_video(to, source, *, caption=None)` | same source shapes |
| `send_audio(to, source, *, mimetype=None)` | voice notes via audio mimetype |
| `send_document(to, source, *, filename=None)` | same source shapes |
| `send_reaction(chat, emoji, message_id)` |  |
| `send_poll(chat, question, options)` |  |
| `download_media(message)` | decrypted, hash-verified `bytes` |
| `create_group(subject, participants)` | returns metadata incl. JID |
| `group_participants_add(jid, phones)` | per-JID results |
| `group_participants_remove(jid, phones)` | per-JID results |

## Subscribing

`client.on(event)` decorator or `client.on(event, handler)`; see
[Events](../events.md). `client.session`, `client.message`, and
`client.group` expose identity and low-level coordinators for advanced
use.
