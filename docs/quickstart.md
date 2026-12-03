# Quickstart

From zero to a chatting client in about five minutes. Requires Python
3.10+ and a spare WhatsApp number — never your daily driver.

## 1. Install

```bash
uv pip install shellzapy
```

## 2. Connect and pair

```python
from zapy import Client

client = Client()  # session "default", SQLite at ./.zapy/default.sqlite

@client.on("message")
async def on_message(msg):
    print(msg.text, "from", msg.sender)
    if msg.text == "ping":
        await msg.reply("pong")

client.run()  # prints a QR, then blocks (Ctrl+C stops cleanly)
```

Scan the printed QR with **WhatsApp → Settings → Linked devices →
Link a device**. The credentials persist — later runs reconnect without
pairing.

> The QR renders as a scannable terminal code with the optional `qr`
> extra (`uv pip install "shellzapy[qr]"`); otherwise the raw code
> prints with the same hint.

## 3. Send your first message

```python
await client.start()
await client.send_text("15551234567", "hello from zapy")
await client.stop()
```

Bare phone numbers work anywhere a JID does; `send_image`,
`send_video`, `send_audio`, and `send_document` take paths, `bytes`,
or file-like objects:

```python
await client.send_image("15551234567", open("photo.jpg", "rb"), caption="hi")
```

No QR in a headless environment? Use a link code instead —
see [Authentication](authentication.md).

## What to read next

- [Authentication](authentication.md) — sessions, stores, re-pairing.
- [Sending messages](messages.md) — replies, quotes, reactions, polls.
- [Media](media.md) — uploads, downloads, captions.
- [Events](events.md) — every event and payload shape.
