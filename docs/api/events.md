# Events API

```python
from zapy import events
```

## `Message`

Inbound chat message with conveniences (helpers need an attached
client, which handler payloads have automatically):

| Field | Type | Meaning |
|---|---|---|
| `text` | `str \| None` | plain text, captions included |
| `sender` | `str` | author JID (group author, else the chat) |
| `chat` | `str` | chat JID |
| `is_group` | `bool` | group vs DM |
| `from_me` | `bool` | our own message (usually skip) |
| `id` | `str` | stanza id |
| `timestamp` | `int \| None` | epoch seconds |
| `media` | `Any \| None` | media sub-message |
| `push_name` | `str \| None` | sender display name |
| `raw` | `Any` | full payload (mapping or protobuf) |

Methods: `await msg.reply(text)`, `await msg.react(emoji)`,
`await msg.download()`.

Helpers: `events.extract_text(message)` pulls text across wrappers
(conversation, extended text, captions, ephemeral);
`events.extract_media(message)` returns the media sub-message or `None`.

## `Receipt`

Delivery/read/played updates: `chat`, `sender`, `state`, `ids`,
`timestamp`. `events` also exposes `QrUpdate` (`qr`), `Paired`
(`me_jid`), `GroupEvent`, `Presence`, and call/chatstate payloads —
see `zapy/events.py` for the full dataclass list.

## JIDs

```python
from zapy import jid

jid.normalize("@…")  # recipient normalization
jid.to_user_jid(...)  # strip device
jid.is_group_jid(...)  # group check
```

Full helper list lives in `zapy/jid.py`.
