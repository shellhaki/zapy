# AGENTS.md - Porting `zapo` (TypeScript) to Python as `zapy`

> You are porting [vinikjkkj/zapo](https://github.com/vinikjkkj/zapo) (MIT, `zapo-js` v1.12.x) to Python.
> Name of the Python package: `zapy` (the TypeScript original is `zapo`; do not confuse the two).
> Read this whole file before writing any code. Re-read section 3 before every task.

---

## 1. Goal and non-goals

**Goal.** A Python library that speaks the WhatsApp Web protocol exactly like `zapo-js`, with an API so simple that a Python developer building an AI agent can be sending and receiving messages in under 10 lines.

**Two priorities, in this order:**
1. **Protocol parity.** Byte-for-byte identical wire behavior to the TS source. A wrong byte means a banned session or a silent failure. There is no "close enough".
2. **Python ergonomics.** The public API must feel native to Python (asyncio, snake_case, dataclasses, decorators). Never leak TS idioms to the user.

**Non-goals (do not build unless the maintainer asks):**
- VoIP / calls (`packages/voip*`), WAM telemetry (`packages/wam`), mobile registration flows (`WaMobile*`, `wa-mob`), the MCP server package, the native crypto package.
- Performance micro-optimizations from the TS code (zero-copy tricks, scratch buffers, batched random pools). Port the **behavior**, not the optimizations.
- A "better" design. Do not refactor protocol logic. Restructure only the public API surface.

---

## 2. Source of truth

1. **The TS source is the spec.** Local clone: a sibling `zapo` checkout (read-only; never edit it), overridable with `ZAPO_ORACLE`. If it is missing, use `gh repo clone vinikjkkj/zapo` next to the `zapy` checkout.
2. **Pin the commit.** Record the exact commit hash you ported from at the top of `PORTING_STATUS.md`. Port from that commit only, even if upstream moves.
3. The TS repo's own `AGENTS.md` describes its architecture and conventions. Read it first. Its mention of `wa-web/` and `wa-mob/` can be ignored: those bundles are not available to you, so **the TS code in `src/` is your oracle**.
4. `spec/` is vendored protocol data and is **reused, not rewritten**:
   - `spec/proto/WAProto.proto` (`proto3`) -> generate Python bindings from it. Never hand-write a message class.
   - `src/transport/binary/tokens.ts` -> generate the Python token tables with a script. Never type them by hand.
   - `spec/version/version.json`, `spec/abprops`, `spec/appstate`, `spec/mex` -> convert with scripts (`scripts/gen_*.py`), commit both the script and the output.
5. **Never invent** a tag, attribute, namespace, constant, timeout, or flow. If you cannot find it in the TS source, stop and ask. Constants (`WA_DEFAULTS`, `WA_NODE_TAGS`, the Noise root CA key, protocol header `WA 6 3`, etc.) are copied verbatim.
6. Keep the MIT license and add attribution to upstream in `LICENSE`/`NOTICE`.

---

## 3. Golden rules (apply to every task)

1. **Read the whole TS file(s) before writing the Python.** Also read its `__tests__/*.test.ts`.
2. **Port the tests with the code.** Every TS test file under `src/**/__tests__/` gets a pytest equivalent. A module is not done until its tests are ported and pass. TS has ~124 test files; use them as the checklist.
3. **Golden vectors beat reasoning.** For every byte-level module (binary codec, framing, noise, hkdf, signal ratchet, media crypto, xeddsa), generate fixtures by running the **TS implementation** (a small Node script in `tools/gen_vectors/`, output to `tests/vectors/*.json`) and assert the Python output matches exactly. Do this before declaring a module done.
4. **No silent deviations.** If you must differ from TS (language limitation, library difference), add a `# DEVIATION:` comment with the reason and log it in `PORTING_STATUS.md`.
5. **No stubs pretending to work.** Unported features raise `NotImplementedError("zapy.<module>: not ported yet, see PORTING_STATUS.md")`. Never return fake data.
6. **Small, verifiable steps.** One module per commit. Run the full test suite before each commit. Update `PORTING_STATUS.md` in the same commit.
7. **Never log or print key material** (private keys, `advSecretKey`, session keys, message plaintext at levels above `trace`). Mirror the TS logging rubric.
8. **Do not touch the network in unit tests.** Use golden vectors and the fake server (section 8). Never connect to real WhatsApp servers from automated tests.
9. When blocked or uncertain about protocol behavior: **stop and write the question in `PORTING_STATUS.md` under "Open questions"**, then continue with an independent module.

---

## 4. Technology decisions (fixed - do not re-litigate)

| Concern | Choice | Notes |
| --- | --- | --- |
| Python | 3.10+ | `match`, `X \| Y` types allowed |
| Concurrency | `asyncio` only | no threads in core; blocking work (sqlite, heavy crypto) via `asyncio.to_thread` |
| WebSocket | `websockets` | client connection to `wss://web.whatsapp.com/ws/chat` |
| Crypto | `cryptography` | X25519, Ed25519, AES-GCM, AES-CBC, HMAC, HKDF, SHA-256/512, PBKDF2 |
| XEdDSA / Edwards math | pure Python port of `src/crypto/core/xeddsa.ts` + `src/crypto/math/*` | Python `int` is arbitrary precision, so no BigInt workarounds; verify with vectors |
| Protobuf | `protobuf` (official) generated from `WAProto.proto` | generated code lives in `zapy/_proto/`, regenerated by `scripts/gen_proto.py`, never edited |
| Models | `dataclasses` (frozen, slots) | no pydantic in core |
| Bytes | `bytes` / `bytearray` / `memoryview` | never `str` for binary data |
| Logging | stdlib `logging` | logger name `zapy.<module>`; same level rubric as TS |
| Persistence | `Protocol` classes mirroring TS store contracts | default backend: SQLite (`sqlite3`); also in-memory and JSON-file |
| Tests | `pytest` + `pytest-asyncio` | |
| Lint/format/types | `ruff`, `mypy --strict` on `zapy/` | CI must pass |
| Packaging | `pyproject.toml`, extras for optional backends | core deps: `websockets`, `cryptography`, `protobuf` only |

Optional extras: `zapy[postgres]`, `zapy[redis]`, `zapy[mongo]`, `zapy[media]` (Pillow/ffmpeg helpers). Core must import and run with only the three core dependencies.

---

## 5. Package layout

Mirror the TS module boundaries so cross-referencing stays trivial. Internal modules are underscore-prefixed (private); only `zapy/__init__.py` is the public surface.

```text
zapy/
  __init__.py            # public API: Client, events, stores, jid helpers
  client.py              # the friendly facade (section 6)
  events.py              # event dataclasses
  stores/                # public: memory, sqlite, json_file; base.py holds the Protocols
  _proto/                # generated protobuf, do not edit
  _protocol/             # constants, defaults, jid, node tags     <- src/protocol
  _transport/
    binary/              # tokens (generated), encoder, decoder    <- src/transport/binary
    noise/               # frame codec, handshake, session, cert   <- src/transport/noise
    node/                # node transport, iq/query, orchestrator <- src/transport/node
    keepalive.py
    comms.py             # websocket + noise lifecycle             <- src/transport/WaComms.ts
  _crypto/               # core primitives, curves, xeddsa, math   <- src/crypto
  _auth/                 # auth client, qr flow, pairing, creds    <- src/auth
  _signal/               # session, ratchet, group, api            <- src/signal
  _message/              # encode, padding, kinds, addons          <- src/message
  _retry/                # retry state and replay                  <- src/retry
  _appstate/             # app-state sync                          <- src/appstate
  _media/                # media crypto + transfer                 <- src/media
  _client/               # connection manager, coordinators        <- src/client
tools/gen_vectors/       # Node scripts that run the TS code to produce golden vectors
scripts/                 # gen_proto.py, gen_tokens.py, gen_version.py, ...
tests/                   # mirrors zapy/ layout; tests/vectors/*.json
PORTING_STATUS.md        # live checklist (section 9)
```

**Naming:** `WaFooBar.ts` -> `_foo_bar.py` or the class `WaFooBar` kept as-is inside a snake_case module. Methods/functions: camelCase -> snake_case. Constants stay `SCREAMING_SNAKE`. Event names are already snake_case in TS (`connection_open`, `group_event`) - keep them identical.

---

## 6. Public API design (the whole point)

The library has two layers: a **simple facade** for 95% of users, and the faithful low-level coordinators underneath (`client.message`, `client.group`, ...) for advanced use. Never force the user through the low-level layer for common tasks.

### Target experience (this must work, verbatim, when the port is complete)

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

1. **Zero-config start.** `Client()` with no arguments must work: default session id, default SQLite store, terminal QR (via an optional tiny QR renderer; fall back to printing the QR string). Everything configurable via keyword arguments.
2. **Pluggable auth/persistence in one argument.** `Client(store=SqliteStore("auth.db"))`, `JsonFileStore("auth.json")`, `MemoryStore()`, `PostgresStore(dsn)`, `RedisStore(url)`. One store object backs all domains by default; advanced users can pass per-domain stores (mirror of `createStore({backends, providers})`).
3. **Two ways to run:** `client.run()` (blocking, sets up the loop and signal handling) and `await client.start()` / `await client.stop()` for embedding in existing asyncio apps. Also support `async with Client() as client:`.
4. **Events:** decorator `@client.on("message")` and `client.on("message", handler)`; handlers may be sync or async; an exception in one handler is logged and never kills the client. Also `await client.wait_for("message", check=...)` for AI-agent style flows.
5. **Event payloads are dataclasses with convenience members:**
   - `msg.text`, `msg.sender`, `msg.chat`, `msg.is_group`, `msg.from_me`, `msg.id`, `msg.timestamp`, `msg.raw` (the full protobuf), `msg.media` (or `None`)
   - `await msg.reply(text)`, `await msg.react(emoji)`, `await msg.download()` for media
6. **Send helpers on the client:** `send_text`, `send_image`, `send_video`, `send_audio`, `send_document`, `send_reaction`, `send_poll`, plus groups: `create_group`, `group_participants_add/remove`, etc. Accept plain Python types: JIDs as `str`, and also accept a bare phone number (`"2348012345678"`) and normalize it. Paths, `bytes`, or file-like objects for media.
7. **JIDs:** plain `str` everywhere in the public API (same as TS), with a `zapy.jid` helper module (`parse`, `normalize`, `is_group`, `to_user_jid`). No JID class required.
8. **Errors:** a small public hierarchy: `ZapoError` -> `ConnectionError`, `AuthError`, `SendError`, `TimeoutError`, `NotLoggedIn`. Every error has a stable `.code`. Messages are human-readable and say what to do.
9. **Type hints everywhere** and `py.typed` shipped, so editors autocomplete. Docstrings on every public symbol with a short example.
10. **AI-engineering friendliness:** everything is plain async functions and dataclasses, no hidden global state, multiple `Client` instances per process work (multi-session), and a runnable `examples/echo_bot.py`, `examples/llm_agent.py` (wiring a message handler to an LLM call), and `examples/multi_session.py` ship with the package.
11. Public API additions beyond what TS exposes are allowed **only** in `client.py`/`events.py`/`stores/` and must be thin wrappers over ported behavior. They must never change protocol behavior.

---

## 7. Port order (strict, bottom-up; each layer has a gate)

Do not start a layer until the previous gate passes. Within a layer, port in the listed order.

| # | Layer | TS source | Gate (must pass to proceed) |
| - | ----- | --------- | --------------------------- |
| 0 | Tooling | - | repo builds, `scripts/gen_proto.py` + `scripts/gen_tokens.py` produce output, CI green, vector generator runs against the TS clone |
| 1 | Crypto core | `src/crypto/**` | hkdf/aes/hmac/x25519/ed25519/xeddsa match TS vectors; `hkdf_split`, nonce counter writer (`write_nonce_counter`: 12-byte nonce, counter in trailing 4 bytes, big-endian) match |
| 2 | Binary codec | `src/transport/binary/**` | encode(decode(x)) round-trips; Python encodes every TS test node to identical bytes; decodes TS-produced bytes to identical trees (incl. JID_PAIR, JID_U/LID/hosted, nibble/hex packing, LIST_8/16, BINARY_8/20/32) |
| 3 | Frame codec + Noise | `src/transport/noise/**` | frame codec handles split/merged chunks and the intro frame; handshake (XX, IK resume, XX-fallback) with fixed ephemeral keys produces TS-identical transcripts and keys; cert chain verification against the root CA |
| 4 | Node transport | `src/transport/node/**`, `keepalive`, `WaComms` | iq request/response matching, timeouts, keepalive ping, against the fake server |
| 5 | Auth + pairing | `src/auth/**` | full QR pairing against the fake server (`FakePairingDriver`); credentials persist and a second run logs in without pairing; `stream:error 515` restart handled |
| 6 | Stores | `src/store/**` | contracts as `Protocol`s; memory + sqlite + json backends pass one shared contract test suite |
| 7 | Signal | `src/signal/**` | X3DH session setup, ratchet encrypt/decrypt, prekey bundles, sender keys match TS vectors both directions; device sync and prekey upload against the fake server |
| 8 | Messages | `src/message/**`, `client/messaging/**` | send + receive text 1:1 and group against `FakePeer`; padding, device fanout, retry/receipt flow |
| 9 | Client + coordinators | `src/client/**` | connection manager reconnect logic; incoming node dispatch; events emitted match TS event map |
| 10 | Facade | section 6 | the target experience snippet works; examples run against the fake server |
| 11 | Media | `src/media/**` | encrypt/decrypt vectors; upload/download against the fake server |
| 12 | App-state, groups, newsletters, privacy, profile, presence, status | `src/appstate/**`, coordinators | one PR per coordinator, each with ported tests |

**Milestone definitions:** after layer 5, "it can log in". After layer 8-10, "it can chat" (this is the first usable release, `0.1.0`). Everything after is incremental.

---

## 8. Testing strategy

1. **Unit tests:** port every `src/**/__tests__/*.test.ts` file. Same scenarios, same inputs, same expected outputs.
2. **Golden vectors:** `tools/gen_vectors/` contains Node scripts that import the TS modules (use `tsx`) and dump inputs and outputs to `tests/vectors/<module>.json` (hex strings). Python tests load the JSON and assert equality. Vectors are committed. Regenerate only when the pinned commit changes.
3. **Integration tests against the TS fake server:** upstream ships `packages/fake-server` (`FakeWaServer`, `FakePeer`, `FakePairingDriver`, `Scenario`). Run it as a subprocess from a pytest fixture (small Node launcher in `tools/fake_server_runner/` exposing a `ws://127.0.0.1:<port>` endpoint plus the root CA public key to trust). Point the Python client at it through a test-only `chat_socket_urls` / `noise_root_ca` override. This is how pairing, login, send, receive, retry and groups are verified without touching WhatsApp.
4. **Flow parity test (manual, maintainer only):** `tests/flow/` holds tests marked `@pytest.mark.live` that use a real account. They are **never** run by agents or CI.
5. **Coverage:** `pytest --cov=zapy` must stay at or above the TS line coverage of the equivalent modules, and every public function has at least one test.
6. CI matrix: Python 3.10, 3.11, 3.12, 3.13 on Linux; macOS smoke job.

---

## 9. Process and reporting

`PORTING_STATUS.md` is the single source of progress. Structure:

```md
Pinned upstream commit: <hash>   (zapo-js <version>)
## Status
| Module | TS path | Py path | Ported | Tests ported | Vectors | Notes |
## Deviations      (every # DEVIATION: comment, with reason)
## Open questions  (blocked items, protocol doubts)
## Decisions       (anything the maintainer approved)
```

Every task ends with: tests green, `ruff` + `mypy --strict` clean, `PORTING_STATUS.md` updated, one focused commit using conventional-commit style (`feat(noise): port handshake`).

When working in parallel (multiple agents): agents own disjoint modules, never edit the same file, and never change shared contracts (`_protocol/constants.py`, store Protocols, the public API) without recording it under "Decisions". The layer gates in section 7 still apply across agents.

---

## 10. Translation pitfalls (check these every time)

- **Integer semantics.** JS bit ops are 32-bit signed and `>>>` is unsigned shift. Frame lengths are 24-bit big-endian (`(b0<<16)|(b1<<8)|b2`). Mask explicitly (`& 0xFF`, `& 0xFFFFFFFF`). JS `number` is a float: check anywhere TS relies on `Number.isSafeInteger` or timestamps in ms vs s.
- **Bytes.** `Uint8Array.subarray` is a zero-copy view; Python slicing of `bytes` copies. Behavior is identical for read-only use; if TS mutates through a view, use `bytearray`/`memoryview` and port carefully. Never mutate `bytes`.
- **Protobuf presence.** The proto is `proto3`. TS code distinguishes `null`/`undefined` from default values on optional fields. Use `HasField()` where the TS checks for presence (`serverHello.static`, etc.), not truthiness.
- **Async ordering.** TS uses promise chains for write ordering (`writeChain` in `WaNoiseSession`) and per-address `StoreLock` for session mutation. Port with `asyncio.Lock` per key and a single writer queue. Never let two coroutines interleave a ratchet read-modify-write.
- **Dedup/in-flight maps.** `PromiseDedup` -> dict of `asyncio.Future`/`Task`, cleaned in `finally`.
- **Timeouts.** Use `asyncio.timeout` / `wait_for` with the exact `WA_DEFAULTS` values (`IQ_TIMEOUT_MS` 15000, `CONNECT_TIMEOUT_MS` 10000, `DEAD_SOCKET_TIMEOUT_MS` 20000, ...).
- **Timing-safe compare.** `hmac.compare_digest` wherever TS uses `uint8TimingSafeEqual`.
- **Crypto sync vs async.** TS makes some ops async only for thread-pool reasons. In Python call `cryptography` synchronously (it is fast) unless profiling says otherwise; keep the same *order* of operations.
- **Strings.** `TEXT_ENCODER.encodeInto` -> `str.encode("utf-8")`. Token and JID string matching is case-sensitive and exact.
- **Dict ordering.** Attribute order inside nodes is not significant on the wire as encoded by TS insertion order; **preserve insertion order** when building nodes so output bytes match the vectors.
- **Number/BigInt in XEdDSA and Edwards math.** Python ints are exact, but keep the same modular reductions and byte endianness (`bigIntToBytesLE`).
- **Event emitter.** Node `EventEmitter` semantics (sync dispatch, order of listeners) must be preserved in the Python emitter; handler exceptions are isolated.

---

## 11. Definition of done (per module)

- [ ] Python code complete and typed (`mypy --strict` clean)
- [ ] Every TS test for the module has a pytest equivalent, all passing
- [ ] Golden vectors match (for byte-level modules)
- [ ] Integration test against the fake server (where applicable)
- [ ] Public docstrings with an example (for public symbols)
- [ ] `PORTING_STATUS.md` row updated, deviations logged
- [ ] No TODOs left without an entry under "Open questions"

---

## 12. Safety and responsibility

- This is an unofficial implementation of a protocol owned by Meta. The README must say so, explain the account-ban risk, and recommend using a dedicated number.
- Do not add anything designed for spam, bulk unsolicited messaging, scraping people's data, or evading WhatsApp's abuse controls. Do not add "anti-ban" evasion features.
- Never commit credentials, session files, QR codes, phone numbers, or real message content. `.zapy/` and `*.sqlite` are gitignored.
