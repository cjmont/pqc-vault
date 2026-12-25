import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import vm from "node:vm";

import {
  PqcVaultError,
  generateKeypair,
  generateSigningKeypair,
  open,
  publicKeyFromSecret,
  seal,
  sign,
  verify,
} from "../dist/index.mjs";

const require = createRequire(import.meta.url);
const native = require("../binding.js");

const text = (s) => Buffer.from(s, "utf8");

/** Assert that `run` rejects with a PqcVaultError carrying `code`. */
const rejectsWith = (run, code, message) =>
  assert.rejects(run, (e) => {
    assert.ok(e instanceof PqcVaultError, `not a PqcVaultError: ${e}`);
    assert.equal(e.name, "PqcVaultError");
    assert.equal(e.code, code);
    if (message !== undefined) assert.equal(e.message, message);
    return true;
  });

// ---- associated data ----

test("associated data must match to open", async () => {
  const { publicKey, secretKey } = await generateKeypair();
  const sealed = await seal(text("4111111111111111"), publicKey, { aad: text("customer:8472/pan") });

  assert.equal(
    (await open(sealed, secretKey, { aad: text("customer:8472/pan") })).toString(),
    "4111111111111111",
  );
  await rejectsWith(
    () => open(sealed, secretKey, { aad: text("customer:9999/pan") }),
    "ERR_PQC_DECRYPTION_FAILED",
    "decryption failed",
  );
  await rejectsWith(() => open(sealed, secretKey), "ERR_PQC_DECRYPTION_FAILED");
  await rejectsWith(() => open(sealed, secretKey, {}), "ERR_PQC_DECRYPTION_FAILED");
});

test("no associated data and empty associated data are the same", async () => {
  const { publicKey, secretKey } = await generateKeypair();
  const sealed = await seal(text("x"), publicKey);
  assert.equal((await open(sealed, secretKey, { aad: Buffer.alloc(0) })).toString(), "x");
  const sealedEmpty = await seal(text("x"), publicKey, { aad: new Uint8Array(0) });
  assert.equal((await open(sealedEmpty, secretKey)).toString(), "x");
});

// ---- rolling upgrade ----

test("suite 1 is still written on request and read by default", async () => {
  const { publicKey, secretKey } = await generateKeypair();
  const legacy = await seal(text("for 0.1.x readers"), publicKey, { suite: 1 });
  assert.equal(legacy[5], 1);
  assert.equal((await open(legacy, secretKey)).toString(), "for 0.1.x readers");
  await rejectsWith(() => open(legacy, secretKey, { aad: text("ctx") }), "ERR_PQC_DECRYPTION_FAILED");
  await rejectsWith(
    () => seal(text("x"), publicKey, { suite: 1, aad: text("ctx") }),
    "ERR_PQC_INVALID_ARGUMENT",
  );
});

test("ML-DSA-65-only signing keys still work", async () => {
  const { publicKey, secretKey } = await generateSigningKeypair({ algorithm: "ml-dsa-65" });
  assert.equal(publicKey.length, 6 + 1952);
  assert.equal(secretKey.length, 6 + 4032);
  const signature = await sign(text("m"), secretKey);
  assert.equal(signature.length, 6 + 3309);
  assert.equal(signature[5], 1);
  assert.equal(await verify(text("m"), signature, publicKey), true);

  await rejectsWith(
    () => sign(text("m"), secretKey, { context: text("login") }),
    "ERR_PQC_UNSUPPORTED",
  );
  assert.equal(await verify(text("m"), signature, publicKey, { context: text("login") }), false);
  await rejectsWith(() => publicKeyFromSecret(secretKey), "ERR_PQC_UNSUPPORTED");
});

// ---- hybrid signatures ----

test("signing keys are hybrid by default", async () => {
  const { publicKey, secretKey } = await generateSigningKeypair();
  assert.equal(publicKey.length, 6 + 32 + 1952);
  assert.equal(secretKey.length, 6 + 32 + 32);
  const signature = await sign(text("transfer 250 EUR"), secretKey);
  assert.equal(signature.length, 6 + 64 + 3309);
  assert.equal(signature[5], 2);
  assert.equal(await verify(text("transfer 250 EUR"), signature, publicKey), true);
  assert.equal(await verify(text("transfer 950 EUR"), signature, publicKey), false);
});

test("a hybrid signature needs both halves", async () => {
  const { publicKey, secretKey } = await generateSigningKeypair();
  const a = await sign(text("a"), secretKey);
  const b = await sign(text("b"), secretKey);
  // Ed25519 half of one signature with the ML-DSA half of the other.
  const spliced = Buffer.concat([a.subarray(0, 70), b.subarray(70)]);
  assert.equal(await verify(text("a"), spliced, publicKey), false);
  assert.equal(await verify(text("b"), spliced, publicKey), false);
});

test("a signature only verifies under its context", async () => {
  const { publicKey, secretKey } = await generateSigningKeypair();
  const signature = await sign(text("4f2a9c"), secretKey, { context: text("login") });
  assert.equal(await verify(text("4f2a9c"), signature, publicKey, { context: text("login") }), true);
  assert.equal(await verify(text("4f2a9c"), signature, publicKey, { context: text("transfer") }), false);
  assert.equal(await verify(text("4f2a9c"), signature, publicKey), false);

  await rejectsWith(
    () => sign(text("m"), secretKey, { context: Buffer.alloc(256) }),
    "ERR_PQC_CONTEXT_TOO_LONG",
  );
  await rejectsWith(
    () => verify(text("m"), signature, publicKey, { context: Buffer.alloc(256) }),
    "ERR_PQC_CONTEXT_TOO_LONG",
  );
});

// ---- keys ----

test("publicKeyFromSecret recomputes the matching public key", async () => {
  const kem = await generateKeypair();
  assert.deepEqual(await publicKeyFromSecret(kem.secretKey), kem.publicKey);
  const signer = await generateSigningKeypair();
  assert.deepEqual(await publicKeyFromSecret(signer.secretKey), signer.publicKey);
  await rejectsWith(() => publicKeyFromSecret(kem.publicKey), "ERR_PQC_INVALID_KEY");
});

test("invalid recipient keys are refused", async () => {
  const { publicKey } = await generateKeypair();

  const lowOrder = Buffer.from(publicKey);
  lowOrder.fill(0, 6, 38); // X25519 point of order 4
  await rejectsWith(() => seal(text("x"), lowOrder), "ERR_PQC_INVALID_KEY", "invalid key");

  const unreduced = Buffer.from(publicKey);
  unreduced.fill(0xff, 38, 38 + 1152); // ML-KEM coefficients above q
  await rejectsWith(() => seal(text("x"), unreduced), "ERR_PQC_INVALID_KEY");

  const alias = Buffer.from(publicKey);
  alias[37] |= 0x80; // non-canonical encoding of the same X25519 key
  await rejectsWith(() => seal(text("x"), alias), "ERR_PQC_INVALID_KEY");
});

test("keys of the wrong kind are refused", async () => {
  const kem = await generateKeypair();
  const signer = await generateSigningKeypair();
  const sealed = await seal(text("x"), kem.publicKey);
  const signature = await sign(text("x"), signer.secretKey);

  await rejectsWith(() => seal(text("x"), signer.publicKey), "ERR_PQC_INVALID_KEY");
  await rejectsWith(() => seal(text("x"), kem.secretKey), "ERR_PQC_INVALID_KEY");
  await rejectsWith(() => open(sealed, kem.publicKey), "ERR_PQC_INVALID_KEY");
  await rejectsWith(() => open(sealed, signer.secretKey), "ERR_PQC_INVALID_KEY");
  await rejectsWith(() => sign(text("x"), kem.secretKey), "ERR_PQC_INVALID_KEY");
  await rejectsWith(() => verify(text("x"), signature, kem.publicKey), "ERR_PQC_INVALID_KEY");
});

// ---- errors ----

test("failures are PqcVaultErrors with a stable code and a generic message", async () => {
  const { publicKey, secretKey } = await generateKeypair();
  const other = await generateKeypair();
  const sealed = await seal(text("secret"), publicKey);

  await rejectsWith(() => open(sealed, other.secretKey), "ERR_PQC_DECRYPTION_FAILED", "decryption failed");
  const tampered = Buffer.from(sealed);
  tampered[tampered.length - 1] ^= 1;
  await rejectsWith(() => open(tampered, secretKey), "ERR_PQC_DECRYPTION_FAILED", "decryption failed");
  await rejectsWith(
    () => open(text("not a sealed message"), secretKey),
    "ERR_PQC_INVALID_CIPHERTEXT",
    "invalid ciphertext format",
  );
  await rejectsWith(() => open(sealed, Buffer.alloc(10)), "ERR_PQC_INVALID_KEY", "invalid key");
});

test("wrong argument types reject the promise instead of throwing", async () => {
  const { publicKey, secretKey } = await generateKeypair();
  const signer = await generateSigningKeypair();
  const bytes = text("x");

  const calls = [
    () => seal("a string", publicKey),
    () => seal(bytes, undefined),
    () => seal(bytes, publicKey, null),
    () => seal(bytes, publicKey, { aad: "ctx" }),
    () => seal(bytes, publicKey, { suite: 3 }),
    () => open(null, secretKey),
    () => open(bytes, [1, 2, 3]),
    () => open(bytes, secretKey, { aad: 5 }),
    () => open(bytes, secretKey, "options"),
    () => sign(bytes, "key"),
    () => sign(123, signer.secretKey),
    () => sign(bytes, signer.secretKey, { context: "login" }),
    () => verify(bytes, bytes, {}),
    () => verify(bytes, new ArrayBuffer(8), signer.publicKey),
    () => verify(bytes, bytes, signer.publicKey, { context: {} }),
    () => generateSigningKeypair({ algorithm: "rsa" }),
    () => generateSigningKeypair("hybrid"),
    () => publicKeyFromSecret(),
  ];
  for (const run of calls) {
    let promise;
    assert.doesNotThrow(() => {
      promise = run();
    }, `threw synchronously: ${run}`);
    assert.ok(promise instanceof Promise, `not a promise: ${run}`);
    await rejectsWith(() => promise, "ERR_PQC_INVALID_ARGUMENT");
  }
});

test("misplaced or misspelt options are refused instead of ignored", async () => {
  const { publicKey, secretKey } = await generateKeypair();
  const signer = await generateSigningKeypair();
  const data = text("x");
  const sealed = await seal(data, publicKey);
  const signature = await sign(data, signer.secretKey);
  class Options {
    constructor() {
      this.aad = text("a");
    }
  }

  const calls = [
    // Bytes passed positionally (as the Rust API takes them).
    () => seal(data, publicKey, text("customer:1")),
    () => open(sealed, secretKey, text("customer:1")),
    () => sign(data, signer.secretKey, text("login")),
    () => verify(data, signature, signer.publicKey, text("login")),
    () => seal(data, publicKey, new Uint8Array(4).buffer),
    () => seal(data, publicKey, new DataView(new ArrayBuffer(4))),
    // Misspelt keys.
    () => seal(data, publicKey, { AAD: text("a") }),
    () => seal(data, publicKey, { Suite: 1 }),
    () => open(sealed, secretKey, { ad: text("a") }),
    () => sign(data, signer.secretKey, { ctx: text("login") }),
    () => verify(data, signature, signer.publicKey, { Context: text("login") }),
    () => generateSigningKeypair({ algo: "ml-dsa-65" }),
    // An option of another function.
    () => open(sealed, secretKey, { suite: 2 }),
    () => sign(data, signer.secretKey, { aad: text("a") }),
    // Objects that are not plain.
    () => seal(data, publicKey, new Map([["aad", text("a")]])),
    () => seal(data, publicKey, new Date()),
    () => seal(data, publicKey, [text("a")]),
    () => seal(data, publicKey, new Options()),
  ];
  for (const run of calls) {
    await rejectsWith(run, "ERR_PQC_INVALID_ARGUMENT");
  }

  // The mistake this guards against: a context passed positionally used to be
  // dropped, so a signature made "for login" verified "for transfer".
  await rejectsWith(
    () => verify(data, signature, signer.publicKey, text("transfer")),
    "ERR_PQC_INVALID_ARGUMENT",
  );
});

test("options are read from the object itself, never from its prototype", async () => {
  const { publicKey, secretKey } = await generateKeypair();
  const polluted = { suite: 1, algorithm: "ml-dsa-65", aad: text("polluted"), context: text("p") };
  for (const [key, value] of Object.entries(polluted)) {
    Object.defineProperty(Object.prototype, key, { value, configurable: true, writable: true });
  }
  try {
    const sealed = await seal(text("x"), publicKey);
    assert.equal(sealed[5], 2);
    assert.equal((await seal(text("x"), publicKey, {}))[5], 2);
    const signer = await generateSigningKeypair();
    assert.equal(signer.publicKey.length, 6 + 32 + 1952);
    const signature = await sign(text("x"), signer.secretKey, {});
    for (const key of Object.keys(polluted)) delete Object.prototype[key];
    // Neither the associated data nor the context was picked up.
    assert.equal((await open(sealed, secretKey)).toString(), "x");
    assert.equal(await verify(text("x"), signature, signer.publicKey), true);
  } finally {
    for (const key of Object.keys(polluted)) delete Object.prototype[key];
  }
});

test("plain objects without a prototype or from another realm are options too", async () => {
  const { publicKey, secretKey } = await generateKeypair();
  const aad = text("record-1");
  const bare = Object.assign(Object.create(null), { aad });
  const foreign = vm.runInNewContext("({})");
  foreign.aad = aad;

  const sealed = await seal(text("x"), publicKey, bare);
  assert.equal((await open(sealed, secretKey, foreign)).toString(), "x");
  await rejectsWith(() => open(sealed, secretKey), "ERR_PQC_DECRYPTION_FAILED");

  // An explicitly undefined option is an absent option.
  const plain = await seal(text("x"), publicKey, { aad: undefined, suite: undefined });
  assert.equal(plain[5], 2);
  assert.equal((await open(plain, secretKey, { aad: undefined })).toString(), "x");
});

test("typed arrays from another realm and views over shared memory are accepted", async () => {
  const { publicKey, secretKey } = await generateKeypair();
  const foreign = vm.runInNewContext("new Uint8Array([1, 2, 3])");
  assert.equal(foreign instanceof Uint8Array, false); // a different realm's Uint8Array
  const sealed = await seal(foreign, publicKey);
  assert.deepEqual([...(await open(sealed, secretKey))], [1, 2, 3]);

  // A view into the middle of a larger buffer: only the viewed bytes are used.
  const big = Buffer.from("....payload....");
  const view = big.subarray(4, 11);
  assert.equal((await open(await seal(view, publicKey), secretKey)).toString(), "payload");
});

test("inputs are copied: changing them after the call does not affect the result", async () => {
  const { publicKey, secretKey } = await generateKeypair();
  const data = Buffer.from("original");
  const pending = seal(data, publicKey);
  data.fill(0x5a); // mutate while the worker thread may still be running
  assert.equal((await open(await pending, secretKey)).toString(), "original");
});

test("many operations in parallel", async () => {
  const { publicKey, secretKey } = await generateKeypair();
  const signer = await generateSigningKeypair();
  const results = await Promise.all(
    Array.from({ length: 64 }, async (_, i) => {
      const message = text(`message ${i}`);
      const opened = await open(await seal(message, publicKey), secretKey);
      const valid = await verify(message, await sign(message, signer.secretKey), signer.publicKey);
      return opened.equals(message) && valid;
    }),
  );
  assert.ok(results.every(Boolean));
});

test("empty and large payloads", async () => {
  const { publicKey, secretKey } = await generateKeypair();
  for (const size of [0, 1, 65_536, 8 * 1024 * 1024]) {
    const data = Buffer.alloc(size, 0xa5);
    const sealed = await seal(data, publicKey);
    assert.equal(sealed.length, size + 1155);
    assert.ok((await open(sealed, secretKey)).equals(data), `size ${size}`);
  }
});

// ---- containment ----

test(
  "a panic in native code rejects the promise and the process keeps running",
  { skip: native.__testPanic ? false : "native addon built without the test-hooks feature" },
  async () => {
    await assert.rejects(() => native.__testPanic(), /internal error/);
    // Still alive and still working afterwards.
    const { publicKey, secretKey } = await generateKeypair();
    assert.equal((await open(await seal(text("ok"), publicKey), secretKey)).toString(), "ok");
  },
);

test("the test hook is not part of the public API", async () => {
  const api = await import("../dist/index.mjs");
  assert.equal("__testPanic" in api, false);
});
