// Layer 3 golden vectors: deterministic XX / IK / XX-fallback handshakes.
//
// Drives the TS handshake classes on both ends with fixed keys and asserts
// each side's view agrees, then dumps every wire frame plus post-handshake
// cipher probes. Equal probes prove transcript + key equality, since the
// ciphertexts depend on the full chaining state.
// Run with the oracle checkout as cwd:
//   cd <oracle> && npx tsx <repo>/tools/gen_vectors/noise_handshake.mjs <out.json>
import { writeFileSync } from "node:fs";

import { fileURLToPath } from "node:url";

const ORACLE =
  process.env.ZAPO_ORACLE ?? fileURLToPath(new URL("../../../zapo", import.meta.url));
const ZAPO_SRC = process.env.ZAPO_SRC ?? `${ORACLE}/src`;
const mod = (p) => import(`${ZAPO_SRC}/${p}`);

const hex = (u8) => Buffer.from(u8).toString("hex");
const out = {};

const { X25519 } = await mod("crypto/curves/X25519.ts");
const { WaNoiseHandshake } = await mod("transport/noise/WaNoiseHandshake.ts");
const { WaNoiseSocket } = await mod("transport/noise/WaNoiseSocket.ts");
const { proto } = await mod("proto.ts");
const { NOISE_XX_NAME, NOISE_IK_NAME, NOISE_XX_FALLBACK_NAME, WA_PROTO_HEADER } =
  await mod("transport/noise/constants.ts");

const fixed = (seed) => {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = (seed * 13 + i * 7 + 1) & 0xff;
  return out;
};
const E_C = fixed(1);
const E_S = fixed(2);
const S_S = fixed(3);
const S_C = fixed(4);
const CERT = new Uint8Array([9, 9, 9, 9, 8, 8, 8, 8, 7, 7, 7, 7]);
const PAYLOAD = new TextEncoder().encode("client-payload-fixture");

const pubOf = (priv) => X25519.keyPairFromPrivateKey(priv).pubKey;
const E_C_PUB = pubOf(E_C);
const E_S_PUB = pubOf(E_S);
const S_S_PUB = pubOf(S_S);
const S_C_PUB = pubOf(S_C);

const encHandshake = (body) => proto.HandshakeMessage.encode(body).finish();
const check = (cond, what) => {
  if (!cond) throw new Error(`vector mismatch: ${what}`);
};

// --- XX ---
{
  const c = new WaNoiseHandshake();
  c.start(NOISE_XX_NAME, WA_PROTO_HEADER);
  c.authenticate(E_C_PUB);
  const clientHello = encHandshake({ clientHello: { ephemeral: E_C_PUB } });

  const s = new WaNoiseHandshake();
  s.start(NOISE_XX_NAME, WA_PROTO_HEADER);
  s.authenticate(E_C_PUB);
  s.authenticate(E_S_PUB);
  s.mixIntoKey(await X25519.scalarMult(E_S, E_C_PUB));
  const encStatic = s.encrypt(S_S_PUB);
  s.mixIntoKey(await X25519.scalarMult(S_S, E_C_PUB));
  const encCert = s.encrypt(CERT);
  const serverHello = encHandshake({
    serverHello: { ephemeral: E_S_PUB, static: encStatic, payload: encCert },
  });

  c.authenticate(E_S_PUB);
  c.mixIntoKey(await X25519.scalarMult(E_C, E_S_PUB));
  check(hex(c.decrypt(encStatic)) === hex(S_S_PUB), "xx static");
  c.mixIntoKey(await X25519.scalarMult(E_C, S_S_PUB));
  check(hex(c.decrypt(encCert)) === hex(CERT), "xx cert");
  const encClientStatic = c.encrypt(S_C_PUB);
  c.mixIntoKey(await X25519.scalarMult(S_C, E_S_PUB));
  const encPayload = c.encrypt(PAYLOAD);
  const clientFinish = encHandshake({
    clientFinish: { static: encClientStatic, payload: encPayload },
  });

  check(hex(s.decrypt(encClientStatic)) === hex(S_C_PUB), "xx client static");
  s.mixIntoKey(await X25519.scalarMult(E_S, S_C_PUB));
  check(hex(s.decrypt(encPayload)) === hex(PAYLOAD), "xx payload");

  const probe1 = c.encrypt(new Uint8Array([1, 2, 3]));
  const probe2 = c.encrypt(new Uint8Array([4, 5]));
  check(hex(s.decrypt(probe1)) === "010203", "xx probe1");
  check(hex(s.decrypt(probe2)) === "0405", "xx probe2");

  out.xx = {
    client_hello: hex(clientHello),
    server_hello: hex(serverHello),
    client_finish: hex(clientFinish),
    probe_c2s_1: hex(probe1),
    probe_c2s_2: hex(probe2),
  };
}

// --- IK resume (success path, no static in serverHello) ---
{
  const c = new WaNoiseHandshake();
  c.start(NOISE_IK_NAME, WA_PROTO_HEADER);
  c.authenticate(S_S_PUB);
  c.authenticate(E_C_PUB);
  c.mixIntoKey(await X25519.scalarMult(E_C, S_S_PUB));
  const encClientStatic = c.encrypt(S_C_PUB);
  c.mixIntoKey(await X25519.scalarMult(S_C, S_S_PUB));
  const encPayload = c.encrypt(PAYLOAD);
  const clientHello = encHandshake({
    clientHello: { ephemeral: E_C_PUB, payload: encPayload, static: encClientStatic },
  });

  const s = new WaNoiseHandshake();
  s.start(NOISE_IK_NAME, WA_PROTO_HEADER);
  s.authenticate(S_S_PUB);
  s.authenticate(E_C_PUB);
  s.mixIntoKey(await X25519.scalarMult(S_S, E_C_PUB));
  const decClientStatic = s.decrypt(encClientStatic);
  s.mixIntoKey(await X25519.scalarMult(S_S, decClientStatic));
  check(hex(s.decrypt(encPayload)) === hex(PAYLOAD), "ik payload");
  s.authenticate(E_S_PUB);
  s.mixIntoKey(await X25519.scalarMult(E_S, E_C_PUB));
  s.mixIntoKey(await X25519.scalarMult(E_S, decClientStatic));
  const encCert = s.encrypt(CERT);
  const serverHello = encHandshake({ serverHello: { ephemeral: E_S_PUB, payload: encCert } });

  c.authenticate(E_S_PUB);
  c.mixIntoKey(await X25519.scalarMult(E_C, E_S_PUB));
  c.mixIntoKey(await X25519.scalarMult(S_C, E_S_PUB));
  check(hex(c.decrypt(encCert)) === hex(CERT), "ik cert");

  const probe = c.encrypt(new Uint8Array([7]));
  check(hex(s.decrypt(probe)) === "07", "ik probe");

  out.ik = {
    client_hello: hex(clientHello),
    server_hello: hex(serverHello),
    probe_c2s: hex(probe),
  };
}

// --- XX fallback (same flow as XX under the fallback protocol name) ---
{
  const c = new WaNoiseHandshake();
  c.start(NOISE_XX_FALLBACK_NAME, WA_PROTO_HEADER);
  c.authenticate(E_C_PUB);
  const clientHello = encHandshake({ clientHello: { ephemeral: E_C_PUB } });

  const s = new WaNoiseHandshake();
  s.start(NOISE_XX_FALLBACK_NAME, WA_PROTO_HEADER);
  s.authenticate(E_C_PUB);
  s.authenticate(E_S_PUB);
  s.mixIntoKey(await X25519.scalarMult(E_S, E_C_PUB));
  const encStatic = s.encrypt(S_S_PUB);
  s.mixIntoKey(await X25519.scalarMult(S_S, E_C_PUB));
  const encCert = s.encrypt(CERT);
  const serverHello = encHandshake({
    serverHello: { ephemeral: E_S_PUB, static: encStatic, payload: encCert },
  });

  c.authenticate(E_S_PUB);
  c.mixIntoKey(await X25519.scalarMult(E_C, E_S_PUB));
  check(hex(c.decrypt(encStatic)) === hex(S_S_PUB), "fb static");
  c.mixIntoKey(await X25519.scalarMult(E_C, S_S_PUB));
  check(hex(c.decrypt(encCert)) === hex(CERT), "fb cert");
  const encClientStatic = c.encrypt(S_C_PUB);
  c.mixIntoKey(await X25519.scalarMult(S_C, E_S_PUB));
  const encPayload = c.encrypt(PAYLOAD);
  const clientFinish = encHandshake({
    clientFinish: { static: encClientStatic, payload: encPayload },
  });

  check(hex(s.decrypt(encClientStatic)) === hex(S_C_PUB), "fb client static");
  s.mixIntoKey(await X25519.scalarMult(E_S, S_C_PUB));
  check(hex(s.decrypt(encPayload)) === hex(PAYLOAD), "fb payload");

  out.fallback = {
    client_hello: hex(clientHello),
    server_hello: hex(serverHello),
    client_finish: hex(clientFinish),
  };
}

// --- post-handshake socket with fixed keys ---
{
  const writeKey = new Uint8Array(32).fill(0x11);
  const readKey = new Uint8Array(32).fill(0x22);
  const socket = new WaNoiseSocket(writeKey, readKey);
  const frame1 = socket.encrypt(new Uint8Array([1, 2, 3]));
  const frame2 = socket.encrypt(new Uint8Array([4, 5, 6, 7]));
  const peer = new WaNoiseSocket(readKey, writeKey);
  check(hex(peer.decrypt(frame1)) === "010203", "socket frame1");
  check(hex(peer.decrypt(frame2)) === "04050607", "socket frame2");
  out.socket = {
    enc_1: hex(frame1),
    enc_2: hex(frame2),
  };
}

writeFileSync(process.argv[2], JSON.stringify(out, null, 2) + "\n");
console.log(`wrote ${process.argv[2]} (${Object.keys(out).length} sections)`);
