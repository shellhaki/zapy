// Layer-0 probe: proves the vector pipeline runs against the TS oracle.
// Run with the oracle checkout as cwd so tsconfig path aliases resolve:
//   cd /Users/shellhaki/zapo && npx tsx /Users/shellhaki/zapy/tools/gen_vectors/smoke.mjs <out.json>
// The oracle is read-only; this script only imports and prints.
import { writeFileSync } from "node:fs";

const ZAPO_SRC = process.env.ZAPO_SRC ?? "/Users/shellhaki/zapo/src";
const { hkdfSplit } = await import(`${ZAPO_SRC}/crypto/core/hkdf.ts`);

const hex = (u8) => Buffer.from(u8).toString("hex");
const [a, b] = hkdfSplit(new Uint8Array([1, 2, 3]), null, new Uint8Array([4]));
writeFileSync(
  process.argv[2],
  JSON.stringify(
    { hkdfSplit: { ikm: "010203", salt: null, info: "04", out_a: hex(a), out_b: hex(b) } },
    null,
    2,
  ) + "\n",
);
console.log(`wrote ${process.argv[2]}`);
