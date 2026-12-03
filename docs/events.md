# Events

Subscribe with a decorator or directly; handlers may be sync or async.
One handler's exception is logged and never kills the client.

```python
@client.on("message")
async def on_message(msg): ...

client.on("receipt", lambda r: print(r.chat, r.state))
```

| Event | Payload | When |
|---|---|---|
| `message` | `Message` | inbound chat message (see below) |
| `receipt` | `Receipt` | delivery/read/played receipts |
| `connection` | state update | socket Noise/session state changes |
| `qr` | `QrUpdate` | pairing QR to display (`update.qr`) |
| `pairing_code` | code update | link-code flow progress |
| `paired` | `Paired` | pairing completed (`me_jid`) |
| `disconnected` | reason | transport dropped |
| `group` | `GroupEvent` | membership/subject changes |
| `presence` | `Presence` | online/typing indicators |
| `chatstate` | composing/paused | per-chat compose state |
| `call` | call update | incoming call signaling |

## Message

```python
msg.text        # str | None — plain text (captions included)
msg.sender      # user JID (group author, else the chat)
msg.chat        # chat JID (group or DM)
msg.is_group    # bool
msg.from_me     # bool — skip these to avoid loops
msg.id          # stanza id
msg.timestamp   # epoch seconds | None
msg.media       # media sub-message or None
msg.push_name   # sender display name | None
await msg.reply(text)     # quotes the inbound message
await msg.react("👍")
await msg.download()      # decrypted media bytes
```

Field reference: [API → Events](api/events.md).
