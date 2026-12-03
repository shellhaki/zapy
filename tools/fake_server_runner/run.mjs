// Fake WhatsApp Web server runner for zapy integration tests.
//
// Starts `FakeWaServer` on an ephemeral port, prints one JSON line with the
// endpoint plus the noise root CA to trust, then serves until killed:
//   {"url": "ws://127.0.0.1:<port>/ws/chat", "rootCaPublicKeyHex": "<64 hex>", "serial": 0}
// Run with the oracle checkout (or ZAPO_ORACLE) as cwd so tsconfig aliases resolve:
//   cd "$ZAPO_ORACLE/packages/fake-server" && npx tsx <this file>
// The oracle is read-only; this script only imports it.
import { readFileSync, writeFileSync } from "node:fs";

import { fileURLToPath } from "node:url";

const ORACLE =
  process.env.ZAPO_ORACLE ?? fileURLToPath(new URL("../../../zapo", import.meta.url));
const { FakeWaServer } = await import(`${ORACLE}/packages/fake-server/src/api/FakeWaServer.ts`);

const server = await FakeWaServer.start();
const rootCa = server.noiseRootCa;
const info = {
  url: server.url,
  rootCaPublicKeyHex: Buffer.from(rootCa.publicKey).toString("hex"),
  serial: rootCa.serial,
};
writeFileSync(process.argv[2] ?? "/dev/stdout", JSON.stringify(info) + "\n");

// Opt-in QR-pairing mode for the auth integration test. The test writes its
// companion material (adv secret + identity pubkey, hex) to a JSON file,
// flips `ready` once pair-device has rotated the ADV secret, and this runner
// drives the primary side (pair-device → pair-success → stream:error 515)
// on the first authenticated connection:
//   ZAPO_PAIRING_MATERIAL=/path/to/material.json
//   ZAPO_PAIRING_OPTIONS={"deviceJid": "...", "deviceLid": "...", "platform": "android"}
const pairingMaterialPath = process.env.ZAPO_PAIRING_MATERIAL;
if (pairingMaterialPath) {
  const pairingOptions = JSON.parse(process.env.ZAPO_PAIRING_OPTIONS ?? "{}");
  const pipeline = await server.waitForNextAuthenticatedPipeline(120_000);
  // The driver sends pair-device first, then resolves the companion material
  // (after the pair-device ack, which rotated the ADV secret). Poll the file
  // the test flips to `ready` once it has published the rotated secret.
  const resolveMaterial = async () => {
    const deadline = Date.now() + 120_000;
    while (Date.now() < deadline) {
      try {
        const parsed = JSON.parse(readFileSync(pairingMaterialPath, "utf8"));
        if (parsed && parsed.ready) {
          return {
            advSecretKey: Buffer.from(parsed.advSecretHex, "hex"),
            identityPublicKey: Buffer.from(parsed.identityPubHex, "hex"),
          };
        }
      } catch {
        // Material file not ready yet; keep polling.
      }
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    throw new Error("pairing material never became ready");
  };
  await server.runPairing(
    pipeline,
    {
      deviceJid: pairingOptions.deviceJid,
      deviceLid: pairingOptions.deviceLid,
      platform: pairingOptions.platform,
    },
    resolveMaterial,
  );
}

// Opt-in echo-peer mode for the facade live test
// (`tests/test_facade_live.py`). After pairing settles and the client
// reconnects with its login payload, a `FakePeer` sends one `ping`
// conversation and waits for the client's `pong` reply, then records the
// observed reply text so the test can assert the round trip:
//
//   ZAPO_ECHO_PEER_JID=5511888888888@s.whatsapp.net
//   ZAPO_ECHO_PING_TEXT=ping
//   ZAPO_ECHO_RESULT=/path/to/echo-result.json
//
// The file contains `{"ping": ..., "pong": ...}` once the reply arrives.
// The server keeps serving until killed. Requires the pairing block above
// (pairing material env) because the peer attaches to the post-pair login
// pipeline.
const echoPeerJid = process.env.ZAPO_ECHO_PEER_JID;
const echoResultPath = process.env.ZAPO_ECHO_RESULT;
if (pairingMaterialPath && echoPeerJid && echoResultPath) {
  const pingText = process.env.ZAPO_ECHO_PING_TEXT ?? "ping";
  const pipelineAfterPair = await server.waitForNextAuthenticatedPipeline(120_000);
  const peer = await server.createFakePeer({ jid: echoPeerJid }, pipelineAfterPair);
  await server.triggerPreKeyUpload(pipelineAfterPair);
  const pongPromise = peer.expectMessage({ timeoutMs: 120_000 });
  await peer.sendConversation(pingText);
  const received = await pongPromise;
  const conversation = received.message?.conversation;
  const extended = received.message?.extendedTextMessage;
  const pong =
    typeof conversation === "string"
      ? conversation
      : typeof extended?.text === "string"
        ? extended.text
        : null;
  writeFileSync(echoResultPath, JSON.stringify({ ping: pingText, pong }) + "\n");
}
const shutdown = async () => {
  try {
    await server.stop();
  } finally {
    process.exit(0);
  }
};
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
