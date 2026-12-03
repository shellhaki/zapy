# Media

Uploads encrypt client-side and publish like any message; downloads
decrypt and verify hashes. Captions ride along.

## Sending

Paths, `bytes`, and binary file-likes all work:

```python
await client.send_image("15551234567", "photo.jpg", caption="look!")
await client.send_image("15551234567", open("photo.jpg", "rb"))
await client.send_video(chat, video_bytes, caption="clip")
await client.send_audio(chat, "voice.ogg", mimetype="audio/ogg; codecs=opus")  # voice note
await client.send_document(chat, "report.pdf", filename="Q3-report.pdf")
```

Every call returns the message id once the server acks the publish.

## Downloading

```python
@client.on("message")
async def on_message(msg):
    if msg.media:
        data: bytes = await client.download_media(msg)
        # or: await msg.download() for the same bytes
```

`msg.media` is the media sub-message (or `None` for text); downloads
verify SHA-256/MAC before returning.

## Notes

- Large uploads stream from disk; failures leave no partial server
  state to clean up.
- Coordinator-level `download` / `download_to_file` / `download_bytes`
  wrap the same path for non-facade use.
