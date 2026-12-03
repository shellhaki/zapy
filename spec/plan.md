# zapy plan

Author: shellhaki
Status: spec
Reference: `/Users/shellhaki/zapo` at `702fefc7de5cab0eedd43a24fbeb359caf6160ef` (read-only, never edit)

## Fixed technology

Python 3.10+, `asyncio` only, `websockets`, `cryptography`, `protobuf`.
XEdDSA / Edwards math is pure Python (no BigInt workarounds needed).
Models are frozen dataclasses with `slots`. Bytes stay `bytes` / `bytearray` / `memoryview`, never `str`.
Logging is stdlib `logging` under `zapy.<module>`. Tests are `pytest` + `pytest-asyncio`.
Lint/format/types: `ruff`, `mypy --strict` on `zapy/`. Packaging: `pyproject.toml`, core deps only
the three above. Optional extras (`postgres`, `redis`, `mongo`, `media`) never leak into core imports.

## Package shape

Mirror TS module boundaries so cross-referencing stays trivial. Private internals are
underscore-prefixed; only `zapy/__init__.py` is public. Layout, naming (`WaFooBar.ts`
to `snake_case` module, `camelCase` to `snake_case`, constants stay `SCREAMING_SNAKE`,
event names kept identical), and the facade rules in `AGENTS.md` §5–§6 apply unchanged.

## Build order (strict, bottom-up)

Do not start a layer until the previous gate passes. Within a layer, build in listed order.

| # | Layer | TS source | Gate |
| - | ----- | --------- | ---- |
| 0 | Tooling | — | repo builds, `gen_proto` + `gen_tokens` produce output, CI green, vector generator runs |
| 1 | Crypto core | `src/crypto/**` | hkdf/aes/hmac/x25519/ed25519/xeddsa + `hkdf_split` + `write_nonce_counter` match TS vectors |
| 2 | Binary codec | `src/transport/binary/**` | round-trips hold; Python encodes every TS test node to identical bytes and decodes TS bytes to identical trees |
| 3 | Frame codec + Noise | `src/transport/noise/**` | split/merged chunks + intro frame handled; XX / IK-resume / XX-fallback transcripts and keys match with fixed keys; cert chain verifies |
| 4 | Node transport | `src/transport/node/**`, keepalive, `WaComms` | iq request/response matching, timeouts, keepalive ping, against the fake server |
| 5 | Auth + pairing | `src/auth/**` | full QR pairing against the fake server; creds persist and second run skips pairing; `stream:error 515` restart handled |
| 6 | Stores | `src/store/**` | `Protocol` contracts; memory + sqlite + json backends pass one shared suite |
| 7 | Signal | `src/signal/**` | X3DH, ratchet, prekeys, sender keys match TS vectors both directions; device sync + prekey upload against fake server |
| 8 | Messages | `src/message/**`, `client/messaging/**` | send + receive 1:1 and group against `FakePeer`; padding, fanout, retry/receipt flow |
| 9 | Client + coordinators | `src/client/**` | reconnect logic; incoming node dispatch; events match TS event map |
| 10 | Facade | purpose target snippet | snippet works verbatim; `examples/echo_bot.py`, `llm_agent.py`, `multi_session.py` run against fake server |
| 11 | Media | `src/media/**` | encrypt/decrypt vectors; upload/download against fake server |
| 12 | App-state, groups, newsletters, privacy, profile, presence, status | `src/appstate/**`, coordinators | one PR per coordinator, each with ported tests |

Milestones: after layer 5, "it can log in". After layers 8–10, "it can chat" — first usable release `0.1.0`.

## How every module is proven

1. Read the whole reference file plus its `__tests__/*.test.ts` before writing Python.
2. Cover the reference tests with code — every `__tests__/*.test.ts` gets pytest equivalents.
3. Golden vectors first for byte-level modules: small Node scripts in `tools/gen_vectors/`
   dump reference inputs/outputs to `tests/vectors/*.json`; Python asserts exact equality.
4. Integration goes through the reference `packages/fake-server` as a subprocess fixture,
   pointed at via test-only `chat_socket_urls` / `noise_root_ca` overrides. No real
   WhatsApp servers from automated tests. `tests/flow/` live tests are maintainer-only.
5. Coverage stays at or above the reference line coverage of the equivalent modules.

## Per-module done checklist

Typed (`mypy --strict` clean), ported tests passing, vectors matching, fake-server
integration where applicable, public docstrings with an example, `PORTING_STATUS.md`
row updated with deviations logged, no orphan TODOs.

Every task ends: tests green, `ruff` + `mypy --strict` clean, `PORTING_STATUS.md`
updated, one focused conventional commit (e.g. `feat(noise): port handshake`).
Unsupported surface raises `NotImplementedError("zapy.<module>: <feature> is not supported yet")`.
A required deviation gets a `# DEVIATION:` comment plus a `PORTING_STATUS.md` entry.
Blocked protocol questions go under "Open questions" and work continues elsewhere.
