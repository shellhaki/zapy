# Sending messages

Every send returns the stanza id. Recipients accept full JIDs or bare
phone numbers.

```python
mid = await client.send_text("15551234567", "hello")
```

## Replies and quotes

Inside a `"message"` handler, `msg.reply(...)` quotes the inbound
message automatically:

```python
@client.on("message")
async def on_message(msg):
    if msg.text and "price" in msg.text.lower():
        await msg.reply("Our pricelist is at example.com/prices")
```

`client.send_text(chat, text, quote=message)` quotes explicitly outside
handlers.

## Reactions and polls

```python
await client.send_reaction(chat, "👍", message_id)
await client.send_poll(chat, "Lunch?", ["Sushi", "Tacos", "Salad"])
```

## Groups

```python
meta = await client.create_group("Book club", ["1555...", "1556..."])
await client.send_text(meta["jid"], "welcome!")
await client.group_participants_add(meta["jid"], ["1557..."])
await client.group_participants_remove(meta["jid"], ["1556..."])
```

Group sends use sender-key encryption; 1:1 chats use pairwise Signal
sessions. Status and broadcast-list publishes are not supported yet.

## Receiving

```python
@client.on("message")
async def on_message(msg):
    if msg.from_me or not msg.text:
        return
    if msg.is_group:
        print("group", msg.chat, msg.sender, msg.text)
    else:
        await msg.reply(f"you said: {msg.text}")
```

`wait_for` fits agent loops better than handlers:

```python
reply = await client.wait_for("message", check=lambda m: m.chat == chat, timeout=30.0)
```

Message payloads: [Events → Message](events.md#message).
