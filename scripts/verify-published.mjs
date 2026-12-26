#!/usr/bin/env node
// Installs pqc-vault into an empty project, the way a user would, and uses it
// through both entry points (ESM and CommonJS), natively and through the
// WebAssembly entry ("pqc-vault/web"), which must read what the native one
// writes and the other way round.
//
// After a release, from the npm registry:
//
//   node scripts/verify-published.mjs 0.2.0
//
// A version that was published seconds ago may not be visible everywhere yet,
// so the install is retried for a few minutes. The platform packages are
// optional dependencies, and npm skips an optional dependency it cannot find
// without failing: an install that brought no platform package counts as one
// that failed, and is retried from an empty directory.
//
// Before a release, from packed tarballs (the main package and the platform
// package of this machine, as `npm pack` wrote them into one directory):
//
//   node scripts/verify-published.mjs 0.2.0 --tarballs <directory>

import { execFileSync, execSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const version = process.argv[2];
const flag = process.argv[3];
if (!/^\d+\.\d+\.\d+(-[\w.]+)?$/.test(version ?? "") || (flag !== undefined && flag !== "--tarballs")) {
  console.error("usage: node scripts/verify-published.mjs <version> [--tarballs <directory>]");
  process.exit(2);
}

let what = `pqc-vault@${version}`;
let attempts = 12;
if (flag === "--tarballs") {
  const directory = resolve(process.argv[4] ?? "");
  const tarballs = readdirSync(directory).filter((name) => name.endsWith(".tgz"));
  if (tarballs.length === 0) {
    console.error(`no .tgz files in ${directory}`);
    process.exit(2);
  }
  what = tarballs.map((name) => JSON.stringify(join(directory, name))).join(" ");
  attempts = 1;
}

const checks = `
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import * as esm from "pqc-vault";
import * as webEsm from "pqc-vault/web";

const require = createRequire(import.meta.url);
const cjs = require("pqc-vault");
const webCjs = require("pqc-vault/web");
const expected = process.argv[2];
assert.equal(require("pqc-vault/package.json").version, expected);

for (const [name, vault] of [["esm", esm], ["cjs", cjs]]) {
  const { publicKey, secretKey } = await vault.generateKeypair();
  const data = Buffer.from("installed from the registry: " + name);
  const aad = Buffer.from("record-42");

  const sealed = await vault.seal(data, publicKey, { aad });
  assert.equal(sealed[5], 2, "suite 2 is the default");
  assert.deepEqual(await vault.open(sealed, secretKey, { aad }), data);
  await assert.rejects(vault.open(sealed, secretKey), { code: "ERR_PQC_DECRYPTION_FAILED" });
  assert.deepEqual(await vault.publicKeyFromSecret(secretKey), publicKey);

  const other = await vault.generateKeypair();
  await assert.rejects(vault.open(sealed, other.secretKey, { aad }), {
    code: "ERR_PQC_DECRYPTION_FAILED",
  });

  const legacy = await vault.seal(data, publicKey, { suite: 1 });
  assert.equal(legacy[5], 1);
  assert.deepEqual(await vault.open(legacy, secretKey), data);

  const signer = await vault.generateSigningKeypair();
  const context = Buffer.from("smoke");
  const signature = await vault.sign(data, signer.secretKey, { context });
  assert.equal(await vault.verify(data, signature, signer.publicKey, { context }), true);
  assert.equal(await vault.verify(data, signature, signer.publicKey), false);
  assert.equal(
    await vault.verify(Buffer.from("tampered"), signature, signer.publicKey, { context }),
    false,
  );
  console.log("ok " + name);
}
for (const [name, web] of [["web esm", webEsm], ["web cjs", webCjs]]) {
  assert.equal("__testPanic" in web, false);
  const { publicKey, secretKey } = await web.generateKeypair();
  assert.equal(Buffer.isBuffer(publicKey), false, "pqc-vault/web resolves to plain Uint8Arrays");
  const data = Buffer.from("WebAssembly, installed from the registry: " + name);
  const aad = Buffer.from("record-42");

  const sealed = await web.seal(data, publicKey, { aad });
  assert.deepEqual(await esm.open(sealed, secretKey, { aad }), data);
  assert.deepEqual(Buffer.from(await web.open(await esm.seal(data, publicKey, { aad }), secretKey, { aad })), data);
  await assert.rejects(web.open(sealed, secretKey), { code: "ERR_PQC_DECRYPTION_FAILED" });

  const signer = await web.generateSigningKeypair();
  const context = Buffer.from("smoke");
  const signature = await web.sign(data, signer.secretKey, { context });
  assert.equal(await esm.verify(data, signature, signer.publicKey, { context }), true);
  assert.equal(await web.verify(data, await esm.sign(data, signer.secretKey, { context }), signer.publicKey, { context }), true);
  assert.equal(await web.verify(data, signature, signer.publicKey), false);
  console.log("ok " + name);
}
console.log("pqc-vault " + expected + " works on " + process.platform + "-" + process.arch);
`;

const dir = mkdtempSync(join(tmpdir(), "pqc-vault-published-"));
try {
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "probe", private: true }));
  writeFileSync(join(dir, "check.mjs"), checks);

  for (let attempt = 1; ; attempt += 1) {
    try {
      execSync(`npm install --no-audit --no-fund --prefer-online ${what}`, {
        cwd: dir,
        stdio: "inherit",
      });
      const scope = join(dir, "node_modules", "@post-quantum-cryptography");
      if (!existsSync(scope) || readdirSync(scope).length === 0) {
        throw new Error("npm installed pqc-vault without a platform package");
      }
      break;
    } catch (error) {
      if (attempt === attempts) throw error;
      console.error(`install failed (attempt ${attempt} of ${attempts}), retrying in 30 s`);
      if (error.status === undefined) console.error(error.message);
      rmSync(join(dir, "node_modules"), { recursive: true, force: true });
      rmSync(join(dir, "package-lock.json"), { force: true });
      await sleep(30_000);
    }
  }

  execFileSync(process.execPath, ["check.mjs", version], { cwd: dir, stdio: "inherit" });
} finally {
  rmSync(dir, { recursive: true, force: true });
}
