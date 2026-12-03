# AGENTS.md - Maintaining `zapy`

> `zapy` is a WhatsApp Web client library for Python: a simple `asyncio`
> API for AI agents, focused on ease and performance. Protocol behavior
> is verified against a reference implementation (MIT `zapo-js` v1.12.x,
> pinned commit in `Module coverage`); see `NOTICE` for attribution.
> Read this whole file before writing code. Re-read section 3 before
> every task.

---

## 1. Goal and non-goals

**Goal.** A library that speaks the WhatsApp Web protocol exactly, with
an API so simple that a Python developer building an AI agent can be
sending and receiving messages in under 10 lines.

**Two priorities, in this order:**
1. **Protocol parity.** Byte-for-byte identical wire behavior to the
   reference implementation. A wrong byte means a banned session or a
   silent failure. There is no "close enough".
2. **Python ergonomics.** The public API must feel native to Python
   (asyncio, snake_case, dataclasses, decorators). Never leak foreign
   idioms to the user.

**Non-goals (do not build unless the maintainer asks):**
- VoIP / calls, WAM telemetry, mobile registration flows (`WaMobile*`),
  the MCP server package, the native crypto package.
- Performance micro-optimizations (zero-copy tricks, scratch buffers,
  batched random pools). Match the **behavior**, not the optimizations.
- A "better" protocol design. Restructure only the public API surface.

---

## 2. Source of truth

1. **The reference implementation is the spec for wire behavior.**
   Local clone: a sibling `zapo` checkout (read-only; never edit it),
   overridable with `ZAPO_ORACLE`.
2. **Pin the commit.** The exact reference commit hash lives at the top
   of `Module coverage`. Verify against that commit only.
3. `spec/` holds vendored protocol data and is **reused, not rewritten**:
   - `spec/proto/WAProto.proto` (`proto3`) -> generate Python bindings
     from it. Never hand-write a message class.
   - `spec/tokens/`, `spec/version/`, `spec/abprops/`,
     `spec/appstate/`, `spec/mex/` -> converted with `scripts/gen_*.py`.

---

## 3. Iron rules (re-read before every task)

1. **Read first.** Search every call site of the symbol you are changing;
   read the existing tests, types, and callers. They encode the real
   contract: error types, return shapes, defaults, identity/caching
   semantics. Match sibling code; reuse its helpers.
2. **Cover every clause.** Happy path plus error, edge, and boundary
   inputs (empty/None/malformed, reset mid-operation, concurrency).
   A happy-path-only patch is incomplete.
3. **Tests come with the change.** Committed tests live next to the code
   (`tests/` mirrors `zapy/`). Unit tests never touch the network: golden
   vectors and fake-server fixtures only. Live-server tests are marked
   `integration`; CI splits unit vs integration jobs.
4. **TypeScript `throw new Error(msg)` maps to `ValueError(msg)`** with
   the message text preserved. (One deliberate exception: GCM auth
   failure raises `cryptography.exceptions.InvalidTag`.)
5. **No stubs pretending to work.** Unsupported features raise
   `NotImplementedError("zapy.<module>: <feature> is not supported yet")`.
   Never return fake data.
6. **Keep crypto synchronous; no thread pools.** The reference wraps
   some ops in async only for its own threading; call `cryptography`
   synchronously in the same order of operations.
7. **Import rule.** Submodules import store contracts from their leaf
   modules (e.g. `zapy._store.contracts.device_list`), never from the
   `zapy._store.contracts` package `__init__` — or the
   store→auth→signal→store cycle breaks isolated test collection.
8. **`WaMobile*` flows are explicit non-goals.**

---

## 4. Gates (every task ends here)

- `ruff check .` clean; changed files `ruff format` clean.
- `mypy zapy scripts tests` clean under `--strict`.
- `pytest -m "not integration"` green, plus the touched integration
  tests where they exist (`pytest -m integration` needs node + oracle).
- `Module coverage` updated; one focused commit, conventional-commit
  style (`feat(signal): ...`, `fix(auth): ...`).

When working in parallel (multiple agents): agents own disjoint modules,
never edit the same file, and never change shared contracts
(`_protocol/`, store Protocols, the public API) without recording it.
CI runs the same gates on Python 3.10–3.13 (Linux) plus a macOS smoke job.

---

## 5. Code conventions

| Area | Rule |
|---|---|
| XEdDSA / Edwards math | pure Python (`zapy/_crypto/math/`); `int` is arbitrary precision, verify with vectors |
| Models | frozen dataclasses with `slots` |
| Bytes | `bytes` / `bytearray` / `memoryview`, never `str`; never mutate `bytes` |
| Logging | stdlib `logging` under `zapy.<module>` |
| Errors | small public hierarchy in `zapy/errors.py` (`ZapyError` -> `ConnectionError`, `AuthError`, `SendError`, `TimeoutError`); stable `.code`, human-readable messages |
| JIDs | plain `str` in the public API; helpers in `zapy/jid.py` |
| Events | names identical to the reference (`message`, `qr`, `paired`, ...); sync dispatch in listener order; handler exceptions are logged, never fatal |
| Async | `asyncio.Lock` per key for ratchet/session read-modify-write; single writer queue for socket writes; `asyncio.timeout`/`wait_for` with the `WA_DEFAULTS` values |
| Protobuf | `proto3`; use `HasField()` where the reference checks presence, not truthiness |
| Timing-safe compare | `hmac.compare_digest` wherever the reference uses timing-safe equality |

---

## 6. Public API design (the whole point)

The library has two layers: a **simple facade** for 95% of users, and
the faithful low-level coordinators underneath (`client.message`,
`client.group`, ...) for advanced use. Never force the user through the
low-level layer for common tasks.

### Target experience (this must keep working, verbatim)

```python
from zapy import Client

client = Client()  # session "default", SQLite at ./.zapy/default.sqlite, QR printed in terminal

@client.on("message")
async def on_message(msg):
    if msg.text == "ping":
        await msg.reply("pong")

client.run()  # connects, pairs on first run, reconnects automatically, handles Ctrl+C
```

### Rules for the facade

1. **Zero-config start.** `Client()` with no arguments must work.
2. **Pluggable auth/persistence in one argument.**
   `Client(store=SqliteStore("auth.db"))`, `JsonFileStore`, `MemoryStore`.
3. **Two ways to run:** blocking `client.run()` and
   `await client.start()` / `await client.stop()`, plus `async with`.
4. **Events:** decorator and direct `@client.on("message")` forms;
   handlers may be sync or async; `await client.wait_for(...)` for
   agent-style flows.
5. **Event payloads are dataclasses** (`msg.text/sender/chat/is_group/from_me/id/timestamp/raw/media`,
   `await msg.reply/react/download`).
6. **Send helpers:** `send_text/image/video/audio/document/reaction/poll`,
   groups, receipts, `request_pairing_code`. Accept JIDs or bare phone
   numbers; paths, `bytes`, or file-likes for media.
7. **Type hints everywhere** and `py.typed` shipped. Docstrings with a
   short example on every public symbol.
8. Public API additions must be thin wrappers over covered behavior and
   must never change protocol behavior.

---

## 7. Testing strategy

1. **Unit tests:** same scenarios, same inputs, same expected outputs
   as the reference suites. Golden vectors live in `tests/vectors/`
   (hex strings); Python tests load the JSON and assert equality.
2. **Integration tests** run the reference fake server as a subprocess
   (launcher in `tools/fake_server_runner/`, `ws://127.0.0.1:<port>`)
   through test-only socket/CA overrides. Pairing, login, send,
   receive, retry, and groups are verified without touching WhatsApp.
3. **Coverage:** every public function has at least one test.
4. Never commit credentials, session files, QR codes, phone numbers, or
   real message content. `.zapy/` and `*.sqlite` are gitignored.

---

## 8. Definition of done (per change)

- [ ] Python code complete and typed (`mypy --strict` clean)
- [ ] Tests added/updated, all passing (unit + touched integration)
- [ ] Golden vectors match (for byte-level changes)
- [ ] Public docstrings with an example (for public symbols)
- [ ] `Module coverage` row updated, deviations logged
- [ ] No TODOs left unrecorded

---

## 9. Safety and responsibility

- This is an unofficial implementation of a protocol owned by Meta. The
  README must say so, explain the account-ban risk, and recommend using
  a dedicated number.
- Do not add anything designed for spam, bulk unsolicited messaging,
  scraping people's data, or evading WhatsApp's abuse controls. Do not
  add "anti-ban" evasion features.
- Never commit credentials, session files, QR codes, phone numbers, or
  real message content. `.zapy/` and `*.sqlite` are gitignored.
