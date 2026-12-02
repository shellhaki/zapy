// Fake WhatsApp Web server runner for zapy integration tests.
//
// Starts `FakeWaServer` on an ephemeral port, prints one JSON line with the
// endpoint plus the noise root CA to trust, then serves until killed:
//   {"url": "ws://127.0.0.1:<port>/ws/chat", "rootCaPublicKeyHex": "<64 hex>", "serial": 0}
// Run with the oracle checkout (or ZAPO_ORACLE) as cwd so tsconfig aliases resolve:
//   cd "$ZAPO_ORACLE/packages/fake-server" && npx tsx <this file>
// The oracle is read-only; this script only imports it.
import { writeFileSync } from "node:fs";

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
const shutdown = async () => {
  try {
    await server.stop();
  } finally {
    process.exit(0);
  }
};
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
