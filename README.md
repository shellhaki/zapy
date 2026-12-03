# zapy

**WhatsApp client library for Python — easy and performant.**

```python
from zapy import Client

client = Client()  # SQLite session in ./.zapy/, QR pairing on first run

@client.on("message")
async def on_message(msg):
    if msg.text == "ping":
        await msg.reply("pong")

client.run()
```

[![CI](https://github.com/shellhaki/zapy/actions/workflows/ci.yml/badge.svg)](https://github.com/shellhaki/zapy/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-github%20pages-blueviolet.svg)](https://shellhaki.github.io/zapy/)

[Documentation](https://shellhaki.github.io/zapy/) ·
[Quickstart](https://shellhaki.github.io/zapy/quickstart/) ·
[API reference](https://shellhaki.github.io/zapy/api/client/) ·
[Examples](https://github.com/shellhaki/zapy/tree/main/examples)

## Why zapy?

- **Easy** — one `Client`, decorator handlers, quoted replies in one
  call. Sessions, reconnects, and retries are handled inside.
- **Performant** — `asyncio` throughout, binary Noise transport, and
  bounded memory caches. No threads, no heavyweight dependencies.
- **Complete** — text, media, reactions, polls, groups, newsletters,
  presence, receipts, app-state sync, and multi-device signal encryption.
- **Durable** — auth and signal state persist in SQLite, JSON, or memory
  stores. Pair once, restart freely.

## Install

Requires Python 3.10+.

```bash
uv pip install "zapy @ git+https://github.com/shellhaki/zapy.git"
```

## Pairing

First run prints a QR — scan it with **WhatsApp → Linked devices**.
Headless instead? Request a link code:

```python
await client.start()
code = await client.request_pairing_code("+15551234567")
print("enter on your phone:", code)  # WhatsApp > Linked devices
await client.wait_for("paired", timeout=300.0)
```

See the [authentication guide](https://shellhaki.github.io/zapy/authentication/).

## More examples

`examples/` has runnable bots — [echo_bot.py](examples/echo_bot.py),
[llm_agent.py](examples/llm_agent.py), and
[multi_session.py](examples/multi_session.py) — plus a full production
example in [zapy-chatbot](https://github.com/shellhaki/zapy-chatbot)
(QR + link-code auth, SQLite sessions, Meta Muse Spark chat).

## Developing

```bash
uv sync            # creates .venv, installs zapy + dev tools (Python 3.12)
uv run pytest      # unit suite (offline: golden vectors + fake server)
uv run ruff check . && uv run mypy zapy scripts tests
```

Protocol behavior is verified against the zapo-js reference implementation
(see [NOTICE](NOTICE)).

`ruff` and `mypy --strict` must be clean; unit tests stay offline
(golden vectors and the fake server). See [AGENTS.md](AGENTS.md) for
conventions, and [CHANGELOG.md](CHANGELOG.md) for release history.

> Unofficial implementation of a Meta-owned protocol. Accounts used for
> testing can be banned; use a dedicated number. See
> [`spec/purpose.md`](spec/purpose.md) for the safety rules.

## License

MIT — see [LICENSE](LICENSE). Protocol lineage is attributed in
[NOTICE](NOTICE).
