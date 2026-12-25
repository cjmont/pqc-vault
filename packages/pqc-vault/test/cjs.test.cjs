"use strict";
// The CommonJS entry point must load the same native binding and expose the same API.
const test = require("node:test");
const assert = require("node:assert/strict");
const vault = require("../dist/index.cjs");

test("CommonJS entry exposes the full API", () => {
  assert.deepEqual(Object.keys(vault).sort(), [
    "PqcVaultError",
    "generateKeypair",
    "generateSigningKeypair",
    "open",
    "publicKeyFromSecret",
    "seal",
    "sign",
    "verify",
  ]);
});

test("CommonJS roundtrip", async () => {
  const { publicKey, secretKey } = await vault.generateKeypair();
  const sealed = await vault.seal(Buffer.from("from require()"), publicKey);
  assert.equal((await vault.open(sealed, secretKey)).toString(), "from require()");

  const signer = await vault.generateSigningKeypair();
  const signature = await vault.sign(Buffer.from("m"), signer.secretKey);
  assert.equal(await vault.verify(Buffer.from("m"), signature, signer.publicKey), true);
});

test("CommonJS errors carry a code", async () => {
  await assert.rejects(
    () => vault.open(Buffer.from("nope"), Buffer.alloc(8)),
    (e) => e instanceof vault.PqcVaultError && e.code === "ERR_PQC_INVALID_CIPHERTEXT",
  );
});
