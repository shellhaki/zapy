// Layer 1 golden vectors: runs the TS crypto oracle, dumps hex JSON.
// Run with the oracle checkout as cwd so tsconfig path aliases resolve:
//   cd <oracle> && npx tsx <repo>/tools/gen_vectors/crypto.mjs <out.json>
// The oracle is read-only; this script only imports and prints.
import { writeFileSync } from "node:fs";

import { fileURLToPath } from "node:url";

const ORACLE =
  process.env.ZAPO_ORACLE ?? fileURLToPath(new URL("../../../zapo", import.meta.url));
const ZAPO_SRC = process.env.ZAPO_SRC ?? `${ORACLE}/src`;
const mod = (p) => import(`${ZAPO_SRC}/${p}`);

const hex = (u8) => Buffer.from(u8).toString("hex");
const out = {};
const errors = {};
const capture = (section, name, fn) => {
  try {
    return fn();
  } catch (error) {
    errors[`${section}.${name}`] = String(error).replace(/^Error: /, "");
    return null;
  }
};

const { hkdf, hkdfSplit } = await mod("crypto/core/hkdf.ts");
const { writeNonceCounter } = await mod("crypto/core/nonce.ts");
const { toSerializedPubKey, toRawPubKey, prependVersion, readVersionedContent } =
  await mod("crypto/core/keys.ts");
const primitives = await mod("crypto/core/primitives.ts");
const { aesGcmEncrypt, aesGcmDecrypt, aesCbcEncrypt, aesCbcDecrypt, aesCbcEncryptWithTrailer,
  aesCtrEncrypt, aesCtrDecrypt, hmacSha256Sign, hmacSha512Sign, pbkdf2Sha256,
  sha1, sha256, sha512, md5Bytes } = primitives;
const enc = new TextEncoder();

// --- hkdf ---
{
  const ikm = new Uint8Array(32).fill(1);
  const salt = new Uint8Array(32).fill(2);
  const one = hkdf(ikm, salt, enc.encode("info"), 32);
  const two = hkdf(ikm, salt, enc.encode("info"), 32);
  if (hex(one) !== hex(two)) throw new Error("hkdf not deterministic");
  const [l, r] = hkdfSplit(ikm, salt, enc.encode("split-info"));
  const [a, b] = hkdfSplit(new Uint8Array([1, 2, 3]), null, new Uint8Array([4]));
  out.hkdf = {
    fixed32: hex(one),
    split_left: hex(l),
    split_right: hex(r),
    null_salt_a: hex(a),
    null_salt_b: hex(b),
  };
}

// --- nonce ---
{
  const nonce = new Uint8Array(12);
  writeNonceCounter(nonce, 0x01020304);
  const overflow = capture("nonce", "overflow", () => {
    writeNonceCounter(new Uint8Array(12), 0x100000000);
    return "no-throw";
  });
  const short = capture("nonce", "short", () => {
    writeNonceCounter(new Uint8Array(8), 1);
    return "no-throw";
  });
  out.nonce = { counter_0x01020304: hex(nonce), overflow, short };
}

// --- keys ---
{
  const raw = new Uint8Array(32).fill(7);
  const serialized = toSerializedPubKey(raw);
  const payload = new Uint8Array([8, 9, 10]);
  const wrapped = prependVersion(payload, 3);
  const badPrefix = capture("keys", "bad_prefix", () => {
    const bad = new Uint8Array(33).fill(7);
    bad[0] = 0x04;
    return toSerializedPubKey(bad);
  });
  const badRaw33 = capture("keys", "bad_raw33", () => {
    const bad = new Uint8Array(33).fill(7);
    bad[0] = 0x04;
    return toRawPubKey(bad);
  });
  const badLen = capture("keys", "bad_len", () => toRawPubKey(new Uint8Array(31)));
  const empty = capture("keys", "empty", () => readVersionedContent(new Uint8Array([]), 3, 0));
  const legacy = capture("keys", "legacy", () =>
    readVersionedContent(prependVersion(payload, 2), 3, 0));
  const unsupported = capture("keys", "unsupported", () =>
    readVersionedContent(prependVersion(payload, 5), 3, 0));
  const truncated = capture("keys", "truncated", () =>
    readVersionedContent(wrapped, 3, wrapped.length - 1));
  out.keys = {
    serialized_fill7: hex(serialized),
    raw_roundtrip: hex(toRawPubKey(serialized)),
    versioned: hex(wrapped),
    versioned_body: hex(readVersionedContent(wrapped, 3, 0)),
    bad_prefix: badPrefix,
    bad_raw33: badRaw33,
    bad_len: badLen,
    empty, legacy, unsupported, truncated,
  };
}

// --- hashes / hmac / pbkdf2 ---
{
  out.hashes = {
    sha1_abc: hex(sha1(enc.encode("abc"))),
    sha256_07: hex(sha256(new Uint8Array([7]))),
    sha256_chunks: hex(sha256([enc.encode("ab"), enc.encode("c")])),
    sha512_abc: hex(sha512(enc.encode("abc"))),
    md5_hello_str: hex(md5Bytes("hello")),
    md5_hello_bytes: hex(md5Bytes(enc.encode("hello"))),
    hmac256: hex(hmacSha256Sign(new Uint8Array(32).fill(6), new Uint8Array([1, 2]))),
    hmac512: hex(hmacSha512Sign(new Uint8Array(32).fill(6), new Uint8Array([1, 2]))),
    pbkdf2_iter1: hex(await pbkdf2Sha256(enc.encode("password"), enc.encode("salt"), 1, 32)),
    pbkdf2_iter1000: hex(await pbkdf2Sha256(enc.encode("password"), enc.encode("salt"), 1000, 32)),
  };
}

// --- AES-GCM ---
{
  const key = new Uint8Array(32).fill(4);
  const nonce12 = new Uint8Array(12).fill(5);
  const pt = new Uint8Array([1, 2, 3, 4, 5]);
  const ct = aesGcmEncrypt(key, nonce12, pt);
  const rt = aesGcmDecrypt(key, nonce12, ct);
  if (hex(rt) !== hex(pt)) throw new Error("gcm round-trip failed");
  const ctAad = aesGcmEncrypt(key, nonce12, pt, new Uint8Array([9, 9]));
  const rtAad = aesGcmDecrypt(key, nonce12, ctAad, new Uint8Array([9, 9]));
  if (hex(rtAad) !== hex(pt)) throw new Error("gcm aad round-trip failed");
  const ctEmpty = aesGcmEncrypt(key, nonce12, new Uint8Array(0));
  const tampered = new Uint8Array(ct);
  tampered[tampered.length - 1] ^= 1;
  const tamperErr = capture("gcm", "tampered", () => {
    aesGcmDecrypt(key, nonce12, tampered);
    return "no-throw";
  });
  out.aes_gcm = {
    ct: hex(ct), ct_aad: hex(ctAad), ct_empty: hex(ctEmpty), tamper_error: tamperErr,
  };
}

// --- AES-CBC (incl. trailer matrix) ---
{
  const key = new Uint8Array(32);
  const iv = new Uint8Array(16);
  for (let i = 0; i < 32; i++) key[i] = (i * 7 + 3) & 0xff;
  for (let i = 0; i < 16; i++) iv[i] = (i * 11 + 5) & 0xff;
  const matrix = [];
  for (const length of [0, 1, 15, 16, 17, 1000]) {
    const plaintext = new Uint8Array(length);
    for (let i = 0; i < length; i++) plaintext[i] = (i * 31) & 0xff;
    const expected = aesCbcEncrypt(key, iv, plaintext);
    for (const trailer of [0, 1, 10]) {
      const res = aesCbcEncryptWithTrailer(key, iv, plaintext, trailer);
      if (res.length !== expected.length + trailer) throw new Error("trailer length");
      if (hex(res.subarray(0, expected.length)) !== hex(expected)) throw new Error("trailer prefix");
      matrix.push({ length, trailer, out: hex(res) });
    }
  }
  const badTrailers = {};
  for (const bad of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    badTrailers[String(bad)] = capture("cbc", "trailer", () => {
      aesCbcEncryptWithTrailer(key, iv, new Uint8Array(32), bad);
      return "no-throw";
    });
  }
  out.aes_cbc = { matrix, bad_trailers: badTrailers };
}

// --- AES-CTR ---
{
  const key = new Uint8Array(32).fill(9);
  const ctr = new Uint8Array(16).fill(3);
  const pt = new Uint8Array([10, 20, 30, 40]);
  const ct = aesCtrEncrypt(key, ctr, pt);
  const rt = aesCtrDecrypt(key, ctr, ct);
  if (hex(rt) !== hex(pt)) throw new Error("ctr round-trip failed");
  out.aes_ctr = { ct: hex(ct) };
}

// --- X25519 ---
{
  const { X25519, clampCurvePrivateKeyInPlace, montgomeryToEdwardsPublic } =
    await mod("crypto/curves/X25519.ts");
  const privA = new Uint8Array(32);
  const privB = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    privA[i] = (i * 7 + 3) & 0xff;
    privB[i] = (i * 11 + 5) & 0xff;
  }
  const pairA = X25519.keyPairFromPrivateKey(privA);
  const pairB = X25519.keyPairFromPrivateKey(privB);
  const sharedAB = await X25519.scalarMult(privA, pairB.pubKey);
  const sharedBA = await X25519.scalarMult(privB, pairA.pubKey);
  if (hex(sharedAB) !== hex(sharedBA)) throw new Error("dh asymmetry");
  const clamped = clampCurvePrivateKeyInPlace(new Uint8Array(32).fill(255));
  const baseU = new Uint8Array(32);
  baseU[0] = 9;
  const canonical = new Uint8Array(32);
  canonical[0] = 0xec;
  canonical.fill(0xff, 1, 31);
  canonical[31] = 0x7f;
  const nonCanonical = new Uint8Array(canonical);
  nonCanonical[31] = 0xff;
  out.x25519 = {
    priv_a: hex(privA),
    pub_a: hex(pairA.pubKey),
    priv_b: hex(privB),
    pub_b: hex(pairB.pubKey),
    shared: hex(sharedAB),
    clamped_ff: hex(clamped),
    u9_edwards: hex(montgomeryToEdwardsPublic(baseU, 0)),
    p1_error: capture("x25519", "p1", () => montgomeryToEdwardsPublic(canonical, 0)),
    p1_noncanon_error: capture("x25519", "p1nc", () => montgomeryToEdwardsPublic(nonCanonical, 0)),
  };
}

// --- Ed25519 (fixed seed; pub derived via node, transcript cross-checked) ---
{
  const { Ed25519 } = await mod("crypto/curves/Ed25519.ts");
  const { ED25519_PKCS8_PREFIX } = await mod("crypto/curves/constants.ts");
  const { createPrivateKey, createPublicKey } = await import("node:crypto");
  const seed = new Uint8Array(32);
  for (let i = 0; i < 32; i++) seed[i] = (i * 13 + 1) & 0xff;
  const privObj = createPrivateKey({
    key: Buffer.concat([Buffer.from(ED25519_PKCS8_PREFIX), Buffer.from(seed)]),
    format: "der", type: "pkcs8",
  });
  const pubRaw = new Uint8Array(
    createPublicKey(privObj).export({ format: "der", type: "spki" }).subarray(-32));
  const msg = new Uint8Array([5, 6, 7, 8]);
  const sig = await Ed25519.sign(msg, seed);
  const ok = await Ed25519.verify(msg, sig, pubRaw);
  const wrong = await Ed25519.verify(new Uint8Array([9]), sig, pubRaw);
  if (!ok || wrong) throw new Error("ed25519 vector failed");
  out.ed25519 = {
    seed: hex(seed), pub: hex(pubRaw), msg: hex(msg), sig: hex(sig),
  };
}

// --- le / mod ---
{
  const { bytesToBigIntLE, bigIntToBytesLE } = await mod("crypto/math/le.ts");
  const { mod: modFn, modGroup } = await mod("crypto/math/mod.ts");
  const { FIELD_P, GROUP_L } = await mod("crypto/math/constants.ts");
  out.le_mod = {
    le_01020304: hex(bigIntToBytesLE(0x01020304n, 8)),
    le_back: bytesToBigIntLE(bigIntToBytesLE(0x01020304n, 8)).toString(16),
    mod_neg1: modFn(-1n).toString(16),
    mod_group_plus2: modGroup(GROUP_L + 2n).toString(16),
    field_p: FIELD_P.toString(16),
    group_l: GROUP_L.toString(16),
  };
}

// --- fe ops over the fixed value set ---
{
  const { fe, feAdd, feSub, feNeg, feMul, feSqr, feInv, feFromBigInt, feToBigInt, feFromBytes } =
    await mod("crypto/math/fe.ts");
  const { FIELD_P } = await mod("crypto/math/constants.ts");
  const p = FIELD_P;
  const values = [
    0n, 1n, 19n, p - 1n, p - 19n,
    0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefn % p,
    0xdeadbeefcafebabe0000000000000001deadbeefcafebabe0000000000000001n % p,
  ];
  const H = (v) => v.toString(16).padStart(64, "0");
  const feHex = {};
  for (const a of values) {
    for (const b of values) {
      const o = fe();
      feMul(o, feFromBigInt(a), feFromBigInt(b));
      feHex[`mul_${H(a)}_${H(b)}`] = H(feToBigInt(o));
      feAdd(o, feFromBigInt(a), feFromBigInt(b));
      feHex[`add_${H(a)}_${H(b)}`] = H(feToBigInt(o));
      feSub(o, feFromBigInt(a), feFromBigInt(b));
      feHex[`sub_${H(a)}_${H(b)}`] = H(feToBigInt(o));
    }
    const o = fe();
    feSqr(o, feFromBigInt(a));
    feHex[`sqr_${H(a)}`] = H(feToBigInt(o));
    feNeg(o, feFromBigInt(a));
    feHex[`neg_${H(a)}`] = H(feToBigInt(o));
    if (a !== 0n) {
      feInv(o, feFromBigInt(a));
      feHex[`inv_${H(a)}`] = H(feToBigInt(o));
    }
  }
  // aliasing shapes (same inputs the unit tests use)
  const a = values[5], b = values[6];
  const alias = {};
  const t1 = feFromBigInt(a);
  feMul(t1, t1, feFromBigInt(b));
  alias.mul_aab = H(feToBigInt(t1));
  const t2 = feFromBigInt(a);
  feMul(t2, feFromBigInt(b), t2);
  alias.mul_aba = H(feToBigInt(t2));
  const t3 = feFromBigInt(a);
  feAdd(t3, t3, t3);
  alias.add_ccc = H(feToBigInt(t3));
  const t4 = feFromBigInt(a);
  feSub(t4, t4, t4);
  alias.sub_ccc = H(feToBigInt(t4));
  const t5 = feFromBigInt(a);
  feNeg(t5, t5);
  alias.neg_aa = H(feToBigInt(t5));
  const t6 = feFromBigInt(a);
  feSqr(t6, t6);
  alias.sqr_aa = H(feToBigInt(t6));
  // from-bytes path
  const fromBytes = {};
  for (const v of [0n, 1n, p - 1n, (1n << 128n) - 1n]) {
    const raw = Buffer.from(H(v), "hex");
    const f = fe();
    feFromBytes(f, raw);
    fromBytes[H(v)] = H(feToBigInt(f));
  }
  out.fe = { values: values.map(H), ops: feHex, alias, from_bytes: fromBytes };
}

// --- edwards ---
{
  const { scalarMultBase, encodeExtendedPoint } = await mod("crypto/math/edwards.ts");
  const e123 = hex(encodeExtendedPoint(scalarMultBase(123n)));
  const e456 = hex(encodeExtendedPoint(scalarMultBase(456n)));
  if (e123 === e456) throw new Error("edwards not distinct");
  out.edwards = {
    enc_123: e123,
    enc_456: e456,
    enc_0: hex(encodeExtendedPoint(scalarMultBase(0n))),
  };
}

// --- xeddsa (randomized: record one transcript, tests verify properties) ---
{
  const { xeddsaSign, xeddsaVerify } = await mod("crypto/core/xeddsa.ts");
  const { X25519 } = await mod("crypto/curves/X25519.ts");
  const priv = new Uint8Array(32);
  for (let i = 0; i < 32; i++) priv[i] = (i * 13 + 1) & 0xff;
  const msg = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
  const pub = X25519.keyPairFromPrivateKey(priv).pubKey;
  const sig = await xeddsaSign(priv, msg);
  const ok = await xeddsaVerify(pub, msg, sig);
  if (!ok) throw new Error("xeddsa self-verify failed");
  const tampered = new Uint8Array(sig);
  tampered[0] ^= 1;
  const badBit = new Uint8Array(sig);
  badBit[63] |= 0x60;
  out.xeddsa = {
    priv: hex(priv),
    pub: hex(pub),
    msg: hex(msg),
    sig: hex(sig),
    verify_tampered: await xeddsaVerify(pub, msg, tampered),
    verify_short: await xeddsaVerify(pub, msg, sig.subarray(0, 63)),
    verify_badbits: await xeddsaVerify(pub, msg, badBit),
    verify_wrongmsg: await xeddsaVerify(pub, new Uint8Array([9]), sig),
  };
}

out.errors = errors;
writeFileSync(process.argv[2], JSON.stringify(out, null, 2) + "\n");
console.log(`wrote ${process.argv[2]} (${Object.keys(out).length} sections)`);
