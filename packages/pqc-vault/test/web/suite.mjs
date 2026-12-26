// The tests of the "pqc-vault/web" entry. This file uses nothing that only
// Node.js or only a browser has, so the same cases run under node:test
// (test/web.test.mjs) and inside Chromium, Firefox and WebKit
// (test/browser/run.mjs).
//
//   cases({ vault, fixtures, hooks, foreign })
//
//   vault      the module under test
//   fixtures   { v014, v020 }: the interop vectors of the core
//   hooks      whether the build has the test hooks
//   foreign    constructors of another realm: { Uint8Array, Object }
//
// Returns [{ name, run }]; each run() resolves or rejects.

const enc = new TextEncoder();
const dec = new TextDecoder();
const text = (s) => enc.encode(s);
const read = (bytes) => dec.decode(bytes);
const hex = (s) => Uint8Array.from(s.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const copy = (bytes) => new Uint8Array(bytes);

function fail(message) {
  throw new Error(message);
}
function equal(actual, expected, what = "value") {
  if (actual !== expected) fail(`${what}: got ${String(actual)}, expected ${String(expected)}`);
}
function sameBytes(actual, expected, what = "bytes") {
  equal(actual.length, expected.length, `${what} length`);
  for (let i = 0; i < expected.length; i++) {
    if (actual[i] !== expected[i]) fail(`${what}: differ at byte ${i}`);
  }
}
/** A plain Uint8Array of this realm, not a subclass such as Buffer. */
function plainBytes(value, what) {
  equal(Object.getPrototypeOf(value), Uint8Array.prototype, `${what} prototype`);
}

export function cases({ vault, fixtures, hooks, foreign }) {
  const { PqcVaultError, generateKeypair, generateSigningKeypair, open, publicKeyFromSecret, seal, sign, verify } =
    vault;

  /** `run` must reject with a PqcVaultError carrying `code`. */
  async function rejectsWith(run, code, message) {
    let promise;
    try {
      promise = run();
    } catch (error) {
      fail(`threw synchronously instead of rejecting: ${error}`);
    }
    let error;
    try {
      await promise;
    } catch (caught) {
      error = caught;
    }
    if (error === undefined) fail(`did not reject (expected ${code})`);
    if (!(error instanceof PqcVaultError)) fail(`not a PqcVaultError: ${error}`);
    equal(error.name, "PqcVaultError", "name");
    equal(error.code, code, "code");
    if (message !== undefined) equal(error.message, message, "message");
  }

  const list = [];
  const test = (name, run) => list.push({ name, run });

  // ---- round trips and types ----

  test("seal and open round-trip; results are plain Uint8Arrays", async () => {
    const { publicKey, secretKey } = await generateKeypair();
    equal(publicKey.length, 1222, "public key length");
    equal(secretKey.length, 2438, "secret key length");
    const sealed = await seal(text("4111111111111111"), publicKey);
    equal(sealed.length, 16 + 1155, "sealed length");
    const opened = await open(sealed, secretKey);
    equal(read(opened), "4111111111111111");
    for (const [what, value] of Object.entries({ publicKey, secretKey, sealed, opened })) {
      plainBytes(value, what);
    }
  });

  test("keys and sealed messages are fresh every time", async () => {
    const a = await generateKeypair();
    const b = await generateKeypair();
    if (read(a.secretKey) === read(b.secretKey)) fail("two keypairs are equal");
    const one = await seal(text("same"), a.publicKey);
    const two = await seal(text("same"), a.publicKey);
    if (one.every((byte, i) => byte === two[i])) fail("two sealed messages are equal");
  });

  test("associated data must match to open", async () => {
    const { publicKey, secretKey } = await generateKeypair();
    const sealed = await seal(text("4111111111111111"), publicKey, { aad: text("customer:8472/pan") });
    equal(read(await open(sealed, secretKey, { aad: text("customer:8472/pan") })), "4111111111111111");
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
    equal(read(await open(sealed, secretKey, { aad: new Uint8Array(0) })), "x");
    const sealedEmpty = await seal(text("x"), publicKey, { aad: new Uint8Array(0) });
    equal(read(await open(sealedEmpty, secretKey)), "x");
  });

  test("suite 1 is still written on request and read by default", async () => {
    const { publicKey, secretKey } = await generateKeypair();
    const legacy = await seal(text("for 0.1.x readers"), publicKey, { suite: 1 });
    equal(legacy[5], 1, "suite byte");
    equal(read(await open(legacy, secretKey)), "for 0.1.x readers");
    await rejectsWith(() => open(legacy, secretKey, { aad: text("ctx") }), "ERR_PQC_DECRYPTION_FAILED");
    await rejectsWith(() => seal(text("x"), publicKey, { suite: 1, aad: text("ctx") }), "ERR_PQC_INVALID_ARGUMENT");
    await rejectsWith(() => seal(text("x"), publicKey, { suite: 3 }), "ERR_PQC_INVALID_ARGUMENT");
  });

  // ---- what other versions and other languages wrote ----

  test("opens and verifies what pqc-vault 0.2.0 wrote", async () => {
    const f = fixtures.v020;
    const message = hex(f.message_hex);
    sameBytes(await open(hex(f.sealed_v2), hex(f.kem_secret)), message, "sealed_v2");
    sameBytes(await open(hex(f.sealed_v2_aad), hex(f.kem_secret), { aad: hex(f.aad_hex) }), message, "sealed_v2_aad");
    await rejectsWith(() => open(hex(f.sealed_v2_aad), hex(f.kem_secret)), "ERR_PQC_DECRYPTION_FAILED");
    sameBytes(await open(hex(f.sealed_v1), hex(f.kem_secret)), message, "sealed_v1");
    equal(await verify(message, hex(f.hybrid_signature), hex(f.hybrid_sign_public)), true, "hybrid signature");
    equal(
      await verify(message, hex(f.hybrid_signature_context), hex(f.hybrid_sign_public), { context: hex(f.context_hex) }),
      true,
      "hybrid signature with context",
    );
    equal(await verify(message, hex(f.hybrid_signature_context), hex(f.hybrid_sign_public)), false, "context left out");
    equal(await verify(message, hex(f.ml_dsa_signature), hex(f.ml_dsa_sign_public)), true, "ML-DSA signature");
    sameBytes(await publicKeyFromSecret(hex(f.kem_secret)), hex(f.kem_public), "kem public key");
    sameBytes(await publicKeyFromSecret(hex(f.hybrid_sign_secret)), hex(f.hybrid_sign_public), "signing public key");
  });

  test("opens and verifies what pqc-vault 0.1.4 wrote", async () => {
    const f = fixtures.v014;
    const message = hex(f.message_hex);
    sameBytes(await open(hex(f.sealed), hex(f.kem_secret)), message, "sealed");
    equal(await verify(message, hex(f.signature), hex(f.sign_public)), true, "signature");
    const changed = copy(message);
    changed[0] ^= 1;
    equal(await verify(changed, hex(f.signature), hex(f.sign_public)), false, "changed message");
  });

  // ---- signatures ----

  test("signing keys are hybrid by default", async () => {
    const { publicKey, secretKey } = await generateSigningKeypair();
    equal(publicKey.length, 6 + 32 + 1952, "public key length");
    equal(secretKey.length, 6 + 32 + 32, "secret key length");
    const signature = await sign(text("transfer 250 EUR"), secretKey);
    equal(signature.length, 6 + 64 + 3309, "signature length");
    equal(signature[5], 2, "scheme byte");
    plainBytes(signature, "signature");
    equal(await verify(text("transfer 250 EUR"), signature, publicKey), true);
    equal(await verify(text("transfer 950 EUR"), signature, publicKey), false);
  });

  test("a hybrid signature needs both halves", async () => {
    const { publicKey, secretKey } = await generateSigningKeypair();
    const a = await sign(text("a"), secretKey);
    const b = await sign(text("b"), secretKey);
    // Ed25519 half of one signature with the ML-DSA half of the other.
    const spliced = copy(b);
    spliced.set(a.subarray(0, 70));
    equal(await verify(text("a"), spliced, publicKey), false);
    equal(await verify(text("b"), spliced, publicKey), false);
  });

  test("a signature only verifies under its context", async () => {
    const { publicKey, secretKey } = await generateSigningKeypair();
    const signature = await sign(text("4f2a9c"), secretKey, { context: text("login") });
    equal(await verify(text("4f2a9c"), signature, publicKey, { context: text("login") }), true);
    equal(await verify(text("4f2a9c"), signature, publicKey, { context: text("transfer") }), false);
    equal(await verify(text("4f2a9c"), signature, publicKey), false);
    await rejectsWith(() => sign(text("m"), secretKey, { context: new Uint8Array(256) }), "ERR_PQC_CONTEXT_TOO_LONG");
    await rejectsWith(
      () => verify(text("m"), signature, publicKey, { context: new Uint8Array(256) }),
      "ERR_PQC_CONTEXT_TOO_LONG",
    );
  });

  test("ML-DSA-65-only signing keys still work", async () => {
    const { publicKey, secretKey } = await generateSigningKeypair({ algorithm: "ml-dsa-65" });
    equal(publicKey.length, 6 + 1952, "public key length");
    equal(secretKey.length, 6 + 4032, "secret key length");
    const signature = await sign(text("m"), secretKey);
    equal(signature.length, 6 + 3309, "signature length");
    equal(await verify(text("m"), signature, publicKey), true);
    await rejectsWith(() => sign(text("m"), secretKey, { context: text("login") }), "ERR_PQC_UNSUPPORTED");
    equal(await verify(text("m"), signature, publicKey, { context: text("login") }), false);
    await rejectsWith(() => publicKeyFromSecret(secretKey), "ERR_PQC_UNSUPPORTED");
    await rejectsWith(() => generateSigningKeypair({ algorithm: "rsa" }), "ERR_PQC_INVALID_ARGUMENT");
  });

  // ---- keys ----

  test("publicKeyFromSecret recomputes the matching public key", async () => {
    const kem = await generateKeypair();
    sameBytes(await publicKeyFromSecret(kem.secretKey), kem.publicKey);
    const signer = await generateSigningKeypair();
    sameBytes(await publicKeyFromSecret(signer.secretKey), signer.publicKey);
  });

  test("invalid recipient keys are refused", async () => {
    const { publicKey } = await generateKeypair();
    const lowOrder = copy(publicKey);
    lowOrder.fill(0, 6, 38); // X25519 point of order 4
    await rejectsWith(() => seal(text("x"), lowOrder), "ERR_PQC_INVALID_KEY", "invalid key");
    const unreduced = copy(publicKey);
    unreduced.fill(0xff, 38, 38 + 1152); // ML-KEM coefficients above q
    await rejectsWith(() => seal(text("x"), unreduced), "ERR_PQC_INVALID_KEY");
    const alias = copy(publicKey);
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
    for (const at of [sealed.length - 1, sealed.length - 20, 100, 40]) {
      const tampered = copy(sealed);
      tampered[at] ^= 1;
      await rejectsWith(() => open(tampered, secretKey), "ERR_PQC_DECRYPTION_FAILED", "decryption failed");
    }
    await rejectsWith(
      () => open(text("not a sealed message"), secretKey),
      "ERR_PQC_INVALID_CIPHERTEXT",
      "invalid ciphertext format",
    );
    await rejectsWith(() => open(sealed.subarray(0, 500), secretKey), "ERR_PQC_INVALID_CIPHERTEXT");
    await rejectsWith(() => open(sealed, new Uint8Array(10)), "ERR_PQC_INVALID_KEY", "invalid key");
  });

  test("wrong argument types reject the promise instead of throwing", async () => {
    const { publicKey, secretKey } = await generateKeypair();
    const signer = await generateSigningKeypair();
    const wrong = ["a string", 42, null, undefined, {}, [1, 2, 3], new ArrayBuffer(8), new Uint16Array(4)];
    for (const value of wrong) {
      await rejectsWith(() => seal(value, publicKey), "ERR_PQC_INVALID_ARGUMENT", "data must be a Uint8Array");
      await rejectsWith(() => seal(text("x"), value), "ERR_PQC_INVALID_ARGUMENT");
      await rejectsWith(() => open(value, secretKey), "ERR_PQC_INVALID_ARGUMENT");
      await rejectsWith(() => open(text("x"), value), "ERR_PQC_INVALID_ARGUMENT");
      await rejectsWith(() => sign(value, signer.secretKey), "ERR_PQC_INVALID_ARGUMENT");
      await rejectsWith(() => verify(text("x"), value, signer.publicKey), "ERR_PQC_INVALID_ARGUMENT");
      await rejectsWith(() => publicKeyFromSecret(value), "ERR_PQC_INVALID_ARGUMENT");
    }
    await rejectsWith(() => seal(text("x"), publicKey, { aad: "ctx" }), "ERR_PQC_INVALID_ARGUMENT");
    await rejectsWith(() => sign(text("x"), signer.secretKey, { context: "login" }), "ERR_PQC_INVALID_ARGUMENT");
  });

  test("misplaced or misspelt options are refused instead of ignored", async () => {
    const { publicKey, secretKey } = await generateKeypair();
    const signer = await generateSigningKeypair();
    const sealed = await seal(text("x"), publicKey);
    // Bytes where the options object goes: the associated data would be dropped.
    await rejectsWith(
      () => seal(text("x"), publicKey, text("ctx")),
      "ERR_PQC_INVALID_ARGUMENT",
      "options must be an object such as { aad }, not bytes",
    );
    await rejectsWith(() => open(sealed, secretKey, text("ctx")), "ERR_PQC_INVALID_ARGUMENT");
    await rejectsWith(() => open(sealed, secretKey, new ArrayBuffer(3)), "ERR_PQC_INVALID_ARGUMENT");
    await rejectsWith(() => sign(text("x"), signer.secretKey, text("login")), "ERR_PQC_INVALID_ARGUMENT");
    await rejectsWith(() => seal(text("x"), publicKey, "ctx"), "ERR_PQC_INVALID_ARGUMENT");
    await rejectsWith(() => seal(text("x"), publicKey, null), "ERR_PQC_INVALID_ARGUMENT");
    // A misspelt key.
    await rejectsWith(
      () => seal(text("x"), publicKey, { add: text("ctx") }),
      "ERR_PQC_INVALID_ARGUMENT",
      "options.add is not an option here (known: aad, suite)",
    );
    await rejectsWith(() => sign(text("x"), signer.secretKey, { ctx: text("login") }), "ERR_PQC_INVALID_ARGUMENT");
    // Not a plain object.
    await rejectsWith(() => seal(text("x"), publicKey, new Map()), "ERR_PQC_INVALID_ARGUMENT");
    await rejectsWith(() => seal(text("x"), publicKey, [text("ctx")]), "ERR_PQC_INVALID_ARGUMENT");
  });

  test("options are read from the object itself, never from its prototype", async () => {
    const { publicKey, secretKey } = await generateKeypair();
    Object.prototype.aad = text("from the prototype");
    try {
      const sealed = await seal(text("x"), publicKey, {});
      delete Object.prototype.aad;
      equal(read(await open(sealed, secretKey)), "x");
    } finally {
      delete Object.prototype.aad;
    }
    const bare = Object.create(null);
    bare.aad = text("ctx");
    const sealed = await seal(text("x"), publicKey, bare);
    equal(read(await open(sealed, secretKey, { aad: text("ctx") })), "x");
  });

  if (foreign) {
    test("bytes and options that come from another realm are accepted", async () => {
      const { publicKey, secretKey } = await generateKeypair();
      const data = new foreign.Uint8Array([1, 2, 3]);
      if (data instanceof Uint8Array) fail("the foreign Uint8Array is of this realm");
      const options = new foreign.Object();
      options.aad = new foreign.Uint8Array([9]);
      const sealed = await seal(data, new foreign.Uint8Array(publicKey), options);
      sameBytes(await open(sealed, new foreign.Uint8Array(secretKey), { aad: Uint8Array.of(9) }), [1, 2, 3]);
    });
  }

  test("a view over part of a buffer is read as that part only", async () => {
    const { publicKey, secretKey } = await generateKeypair();
    const big = new Uint8Array(64).fill(0xee);
    big.set(text("inner"), 10);
    const sealed = await seal(big.subarray(10, 15), publicKey);
    equal(read(await open(sealed, secretKey)), "inner");
    // A sealed message in the middle of a larger buffer.
    const padded = new Uint8Array(sealed.length + 32);
    padded.set(sealed, 16);
    equal(read(await open(padded.subarray(16, 16 + sealed.length), secretKey)), "inner");
  });

  test("inputs are not changed, and results do not share memory with each other", async () => {
    const { publicKey, secretKey } = await generateKeypair();
    const data = text("unchanged");
    const before = { data: copy(data), publicKey: copy(publicKey), secretKey: copy(secretKey) };
    const sealed = await seal(data, publicKey);
    const first = await open(sealed, secretKey);
    const second = await open(sealed, secretKey);
    sameBytes(data, before.data, "data");
    sameBytes(publicKey, before.publicKey, "public key");
    sameBytes(secretKey, before.secretKey, "secret key");
    first.fill(0);
    equal(read(second), "unchanged", "a result after another one was wiped");
  });

  test("many operations in parallel", async () => {
    const { publicKey, secretKey } = await generateKeypair();
    const messages = Array.from({ length: 64 }, (_, i) => `message ${i}`);
    const sealed = await Promise.all(messages.map((m) => seal(text(m), publicKey)));
    const opened = await Promise.all(sealed.map((s) => open(s, secretKey)));
    opened.forEach((bytes, i) => equal(read(bytes), messages[i]));
  });

  test("empty and large payloads", async () => {
    const { publicKey, secretKey } = await generateKeypair();
    for (const size of [0, 1, 65_536, 8 * 1024 * 1024]) {
      const data = new Uint8Array(size).fill(0xa5);
      const sealed = await seal(data, publicKey);
      equal(sealed.length, size + 1155, `sealed length for ${size}`);
      sameBytes(await open(sealed, secretKey), data, `size ${size}`);
    }
  });

  // ---- containment ----

  if (hooks) {
    test("a panic rejects the promise and the next call runs on a new instance", async () => {
      const { publicKey, secretKey } = await generateKeypair();
      await rejectsWith(() => vault.__testPanic(), "ERR_PQC_INTERNAL", "internal error");
      equal(read(await open(await seal(text("ok"), publicKey), secretKey)), "ok");
      // Several at once, each on whatever instance is current.
      const results = await Promise.allSettled([vault.__testPanic(), generateKeypair(), vault.__testPanic()]);
      equal(results.map((r) => r.status).join(), "rejected,fulfilled,rejected");
      equal(read(await open(await seal(text("still ok"), publicKey), secretKey)), "still ok");
    });
  }

  return list;
}
