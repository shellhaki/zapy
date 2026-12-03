# Errors API

```python
from zapy import errors
```

All errors subclass `ZapyError` and carry a stable machine-readable
`.code` plus a human-readable message saying what to do.

| Class | `.code` | When |
|---|---|---|
| `ZapyError` | `zapy_error` | base class; catch this for everything |
| `ConnectionError` | `connection_error` | used before `start()`, socket failures |
| `AuthError` | `auth_error` | pairing/credential failures |
| `SendError` | `send_error` | publish failed (recipient, nack, timeout) — message includes the cause |
| `TimeoutError` | `timeout` | `wait_for` and ack windows expired |
| `NotLoggedIn` | `not_logged_in` | operation needs a paired session |

```python
try:
    await client.send_text(to, text)
except errors.SendError as exc:
    print(exc.code, exc)  # send_error failed to send message to …: …
```
