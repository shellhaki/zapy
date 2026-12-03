# Module coverage

Reference implementation commit: `702fefc7de5cab0eedd43a24fbeb359caf6160ef` (zapo-js v1.12.2; attribution in NOTICE)

## Status

| Module | Reference path | Py path | Done | Tests | Vectors | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| Tooling | — | `pyproject.toml`, `scripts/`, `tools/gen_vectors/` | yes | smoke only | L0 gate green: pytest 1 passed, ruff clean, mypy strict clean, both generators produce output, tsx smoke dumps vectors |
| Crypto core | `src/crypto/**` | `zapy/_crypto/` | yes | yes | `tests/vectors/crypto.json` (14 sections) | L1 gate green: 43 tests pass, ruff clean, mypy strict clean; vectors match incl. TS-recorded XEdDSA transcript interop |
| Binary codec | `src/transport/binary/**` | `zapy/_transport/binary/` | yes | yes | `tests/vectors/codec_golden.json` (16 fixtures) | L2 gate green: 49 tests pass, ruff clean, mypy strict clean; all 16 TS fixtures byte-identical both directions |
| Frame codec + Noise | `src/transport/noise/**` | `zapy/_transport/noise/` | yes | yes | `tests/vectors/noise_handshake.json` (XX/IK/fallback/socket) | L3 gate green: 69 tests pass, ruff clean, mypy strict clean; XX/IK/fallback wire bytes + post-handshake probe ciphertexts byte-identical both directions |
| Node transport | `src/transport/node/**`, keepalive, `WaComms` | `zapy/_transport/node/`, keepalive, `comms.py`, `web_socket.py` | yes | yes | fake-server integration (connect+handshake+ping, keepalive, timeout) | L4 gate green: 98 tests pass, ruff clean, mypy strict clean; IQ round-trip, keepalive pings, and timeout proven against the live TS fake server |
| Auth + pairing | `src/auth/**` | `zapy/_auth/` | yes | yes | fake-server QR pairing (pair-device → pair-success → 515) | L5 gate green: 138 unit tests pass, ruff clean, mypy strict clean; pairing/shortcake flows, auth client, and live QR handshake proven |
| Stores | `src/store/**` | `zapy/_store/` | yes | yes | reference suites (contracts, memory providers, cache, idle-ttl, locks, create-store) | L6 gate green: 204 tests pass (incl. 4 integration), ruff clean, mypy strict clean; all 16 contract domains, memory backends, locks, caches, noop stores, and the store factory covered |
| Signal | `src/signal/**` | `zapy/_signal/` | yes | yes | reference vectors (session X3DH chains, sender-key KDF, cross-decrypt) | L7 gate green: 264 tests pass (incl. 4 integration), ruff clean, mypy strict clean; double-ratchet sessions, sender-key groups, registration, sync APIs covered and byte-identical to the reference |
| Messages | `src/message/**`, `client/messaging/**` | `zapy/_message/` | yes | yes | reference suites (crypto, encode, kinds, primitives, link-preview, client, messaging) | L8 gate green: 585 tests pass (incl. 4 integration), ruff clean, mypy strict clean; message crypto/encode/kinds/primitives/link-preview/client/messaging covered |
| Client + coordinators | `src/client/**` | `zapy/_client/` | yes | yes | reference suites (coordinators, events, newsletter, persistence, plugins, tokens, builders) | L9 gate green: 1053 tests pass (incl. 4 integration), ruff clean, mypy strict clean; WaClient, connection manager, 20 coordinators, events, newsletter, persistence, plugins, tokens covered (WaMobile* excluded as non-goal) |
| Facade | §6 target snippet | `zapy/client.py`, `events.py` | yes | yes | live QR pairing + ping/pong echo round-trip | L10 gate green: 1136 unit tests pass, ruff clean, mypy strict clean; `tests/test_facade_live.py` (3 integration tests) pairs through the fake server and proves the public `Client`/`@client.on("message")`/`msg.reply` ping/pong round-trip verbatim; `examples/echo_bot.py`, `llm_agent.py`, `multi_session.py` compile and drive the same proven path |
| Media | `src/media/**` | `zapy/_media/` | yes | yes | oracle vectors (encrypt byte-identical, sidecars, retry gold hex) + loopback upload/download round-trip | L11 gate green: 1207 unit tests pass, ruff clean, mypy strict clean; `tests/_media` (48 unit + 5 loopback-integration) covers crypto/container/sticker/conn/transfer/messages; media send + HQ-thumbnail upload NIs lifted; coordinator `download`/`download_to_file`/`download_bytes` wired |
| App-state, groups, newsletters, privacy, profile, presence, status | `src/appstate/**`, coordinators | `zapy/_appstate/`, coordinators | yes | yes | reference suites (crypto, encoding, parsers, sync) | L12 gate green: 16 tests pass, ruff clean, mypy strict clean; all 22 non-mobile coordinators already covered in L9, `app_state_mutation` needed no new wiring |

## Deviations

- `zapy/_crypto/core/nonce.py`: `write_nonce_counter` requires a plain `int`
  in uint32 range (`ValueError` otherwise); TS coerces via `>>>`. Protocol
  callers always pass counters.
- `zapy/_crypto/core/random.py`: sync `random_fill`/`random_int`/`random_bytes`
  instead of TS `random*Async` (same order of operations, no thread pool).
- `zapy/_crypto/core/xeddsa.py`: clamps a copy of the private key; TS mutates
  the caller's buffer in place (`bytes` are immutable). Signature bytes match.
- Error mapping: TS `throw new Error(msg)` becomes `ValueError(msg)` with the
  message text preserved (one deliberate exception: GCM auth failure raises
  `cryptography.exceptions.InvalidTag`, which carries no message).
- `zapy/_crypto/math/prime.py`: extra leaf module holding `FIELD_P`/`GROUP_L`
  to avoid a `constants`↔`fe` import cycle; values re-exported from
  `_crypto.math.constants`, mirroring `constants.ts`.
- `zapy/_signal/**` (L7): ratchet/session crypto is synchronous; the oracle's
  `async` there only wraps a thread pool. Memory TTL expiry is lazy (no
  background timers); `destroy()` only clears state.
- `zapy/_message/**` (L8): `write_random_pad_max16` uses `os.urandom` directly
  instead of the oracle's async batched random pool. The link-preview
  downloader is injected (`LinkPreviewDownloadFn`) instead of driving
  `WaMediaTransferClient`, so proxy/agent options are dropped. Media send and
  HQ thumbnail upload raise `NotImplementedError` pending the media layer
  (L11). Encode helpers work on plain-dict message trees while message crypto
  works on `WAProto_pb2`; `proto_message_to_dict` bridges them.
- Import rule (learned in L8): submodules must import store contracts from
  their leaf modules (e.g. `zapy._store.contracts.device_list`), never from
  the `zapy._store.contracts` package `__init__`, or the
  store→auth→signal→store cycle breaks isolated test collection.
- `zapy/_retry/` (landed in L9): full `src/retry/*` coverage (codec, parse,
  reason, replay service, outbound tracker) wired into the retry
  coordinator's resend path; the coordinator keeps its own record dialect
  internally and converts at the resend boundary. The tracker tolerates
  sync or async store getters (the memory store's are sync).
- `zapy/_protocol/jid.py` (landed in L9): canonical JID helpers
  (`parse_signal_address_from_jid`, `to_user_jid`, `normalize_device_jid`,
  `normalize_recipient_jid`, `is_*_jid`, canonicalization); the signal
  session package and api modules import them instead of local copies.
- `zapy/_protocol/message.py` + `zapy/_transport/wa_version_fetcher.py`
  (landed in L9): stanza vocabularies/nack codes and the sw.js/Android
  version scrapers (injectable fetch, no network in tests).

## Deviations (landed in L11)

- `zapy/_client/media.py` (L9): `download_media_message` returns
  buffered bytes; the oracle returns a `Readable` stream. The
  coordinator `download`/`download_to_file`/`download_bytes` inherit
  this shape (bytes in, bytes out; no partial file can be left by
  `download_to_file`). `maxBytes` caps still apply.
- `zapy/_client/factory.py`: the transfer client is built through
  `WaMediaTransferClientOptions` (the L11 constructor takes a single
  options object); proxy agents are accepted but inert — the Python
  transport is stdlib `http.client` with no agent concept.
- `get_client_media_conn` is `get_media_conn` under its oracle alias
  (`getMediaConn as getClientMediaConn` in `WaClientFactory.ts`).

## Deviations (landed in L10)

- `zapy/_message/client.py` (facade send path): `publish_node` and
  `publish_encrypted` are `async def` (the oracle's `publishNode` is
  `async`); the L8 sync implementation could not await the runtime query. The
  query hook accepts sync or async implementations. `time.sleep`
  became `await asyncio.sleep`.
- `zapy/_client/connection/manager.py`: `build_comms_config` returns
  the `WaCommsConfig` dataclass and the manager reads
  `comms_config.connect_timeout_ms` (attribute access, mirroring
  `WaConnectionManager.ts:358`); the L9 `.get("connectTimeoutMs")`
  dict shape never matched the runtime object.
- `zapy/_message/client.py`: `WaMessagePublishResult`,
  `WaMessageAckMetadata`, `WaMessageUploadInfo` are imported from the
  canonical `zapy._message.types` (the L8 client-local duplicates broke
  `isinstance` across the dispatch boundary). `addressing_mode` keeps
  the canonical `Literal["pn", "lid"] | None`; `ack` is optional.
- `tools/fake_server_runner/run.mjs` echo-peer mode also accepts a
  quoted `extendedTextMessage.text` pong (facade `msg.reply` quotes by
  default), not just a plain `conversation`.

## Open questions

- L5 (done): pairing crypto, credentials flow, QR flow, store/signal slice,
  WaPairingFlow, WaQrFlow, WaShortcakeFlow, WaAuthClient, companion-host, and
  the full QR handshake integration test landed. Pairing/shortcake builders
  live under `zapy/_transport/node/builders/`; the rest travel with their
  coordinator layers.

- L4 defers to consumer layers: `node/builders/*` (with coordinators/messages),
  `node/mex/*`, `node/usync.ts`, `node/WaMobileTcpSocket.ts` (non-goal: `WaMobile*`
  mobile flows), `transport/proxy.py`, `transport/wa-version-fetcher.py`,
  `transport/stream/*` (with coordinators). Their TS tests travel with them.
  `spec/version/version.json` is vendored for the payload builder now; a
  `gen_version` script lands with the app-version layer if a conversion is needed.
- CI runs integration tests against a fresh `zapo` clone at the pinned commit;
  locally the oracle defaults to a sibling `zapo` checkout (`ZAPO_ORACLE` override).

- `WaMobileClientPayload` (and its test) is intentionally not covered: it is
  mobile-flow impersonation under the AGENTS.md non-goals (`WaMobile*`).
- `WaNoiseSession.start` is a sync method returning an awaitable (instead of
  `async def`) so its reset/setup prefix runs at call time like the TS
  `async` method body runs synchronously to its first `await`. Found via the
  `onSocketClosed`-before-start test; without this, `reset()` would wipe a
  pre-set close error.

- `gen_proto.py` normalizations need maintainer review: colliding top-level
  enum values are prefixed with their enum name, and 36 enums with non-zero
  first values gained a `<ENUM>_ZERO_SENTINEL = 0` first value (plus
  `allow_alias` where a zero already existed). Enum numbers are unchanged, so
  the wire is identical; only Python-side symbol names differ, and unset enum
  fields read back as the sentinel on the Python side.
- Authoritative token table sizes at the pinned commit are 235/256 (the survey
  said 234/255 from code reading; the runtime settles it). L2 derives code
  ranges from the real tables, not the survey.
- Packed-string length semantics (resolved in L2, no deviation): the encoder classifies and packs on UTF-16 code units exactly like TS (`charCodeAt`/UTF-16 `length`); UTF-8 encoding replaces lone surrogates with U+FFFD like `TextEncoder`. Golden vectors (nibble/hex packing) pass byte-identical.
- Structural note: L2 added `zapy/_protocol/defaults.py` (server names only; full `WA_DEFAULTS` lands with the protocol layer) and `zapy/_transport/types.py` (`BinaryNode`), mirroring `src/protocol/` and `src/transport/types.ts`.
- `nativeBackend` scope: TS resolves an optional NAPI/WASM accelerator; Python uses pure-Python (`cryptography` + stdlib) only. No behavior is owed to the env-var matrix.
- TS ships no Noise handshake vectors and sessions use fresh ephemeral keys, so a fixed-key vector generator must be written for L3.

## Decisions

- Dev interpreter is uv-managed Python 3.12; `requires-python` stays `>=3.10` (system `python3` is 3.9).
- `gen_tokens.py` parses `tokens.ts` with Python (no node dependency); `gen_proto.py` uses `grpcio-tools` for deterministic output.
- Scratch and probe output live in `.hstack/work/tmp/` for hstack-driven turns.
