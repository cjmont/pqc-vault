// The "pqc-vault/web" entry under Node.js: the cases of test/web/suite.mjs
// (the same ones test/browser/run.mjs runs inside real browsers), and what
// only makes sense here: the WebAssembly entry against the native one.

import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import vm from "node:vm";

import * as native from "../dist/index.mjs";
import * as web from "../dist/web.mjs";
import { cases } from "./web/suite.mjs";

const require = createRequire(import.meta.url);
const vector = (name) =>
  JSON.parse(readFileSync(new URL(`../../../crates/pqc-vault-core/tests/vectors/${name}`, import.meta.url), "utf8"));
const fixtures = { v014: vector("interop-0.1.4.json"), v020: vector("interop-0.2.0.json") };

const foreign = vm.runInNewContext("({ Uint8Array, Object })");

// What is published, case by case.
for (const { name, run } of cases({ vault: web, fixtures, hooks: false, foreign })) {
  test(name, run);
}

// The same code with the function that makes it panic, when it was built.
const hooksUrl = new URL("../dist/web.hooks.mjs", import.meta.url);
const withHooks = existsSync(hooksUrl) ? await import(hooksUrl.href) : undefined;
const panic = withHooks
  ? cases({ vault: withHooks, fixtures, hooks: true, foreign }).filter(({ name }) => name.includes("panic"))
  : [];
test(
  "a panic rejects the promise and the next call runs on a new instance",
  { skip: withHooks ? false : "WebAssembly built without the test-hooks feature" },
  async () => {
    assert.equal(panic.length, 1);
    await panic[0].run();
  },
);

// ---- the WebAssembly entry and the native entry read each other ----

const text = (s) => Buffer.from(s, "utf8");

test("what one entry seals, the other opens", async () => {
  const a = await web.generateKeypair();
  const b = await native.generateKeypair();
  for (const { publicKey, secretKey } of [a, b]) {
    const aad = text("record:42");
    const fromWeb = await web.seal(text("sealed in WebAssembly"), publicKey, { aad });
    assert.equal((await native.open(fromWeb, secretKey, { aad })).toString(), "sealed in WebAssembly");
    const fromNative = await native.seal(text("sealed natively"), publicKey, { aad });
    assert.equal(Buffer.from(await web.open(fromNative, secretKey, { aad })).toString(), "sealed natively");
    const legacy = await web.seal(text("suite 1"), publicKey, { suite: 1 });
    assert.equal((await native.open(legacy, secretKey)).toString(), "suite 1");
  }
});

test("what one entry signs, the other verifies", async () => {
  const context = text("login");
  for (const algorithm of ["hybrid", "ml-dsa-65"]) {
    const a = await web.generateSigningKeypair({ algorithm });
    const b = await native.generateSigningKeypair({ algorithm });
    for (const { publicKey, secretKey } of [a, b]) {
      const options = algorithm === "hybrid" ? { context } : undefined;
      const fromWeb = await web.sign(text("m"), secretKey, options);
      assert.equal(await native.verify(text("m"), fromWeb, publicKey, options), true);
      assert.equal(await native.verify(text("n"), fromWeb, publicKey, options), false);
      const fromNative = await native.sign(text("m"), secretKey, options);
      assert.equal(await web.verify(text("m"), fromNative, publicKey, options), true);
      assert.equal(await web.verify(text("n"), fromNative, publicKey, options), false);
    }
  }
});

test("both entries derive the same public key and refuse the same keys", async () => {
  const { publicKey, secretKey } = await native.generateKeypair();
  assert.deepEqual(Buffer.from(await web.publicKeyFromSecret(secretKey)), publicKey);
  const lowOrder = Buffer.from(publicKey);
  lowOrder.fill(0, 6, 38);
  for (const entry of [web, native]) {
    await assert.rejects(() => entry.seal(text("x"), lowOrder), { code: "ERR_PQC_INVALID_KEY", message: "invalid key" });
  }
});

test("Buffers are accepted, and results are Uint8Arrays that are not Buffers", async () => {
  const { publicKey, secretKey } = await web.generateKeypair();
  const sealed = await web.seal(Buffer.from("x"), Buffer.from(publicKey));
  assert.equal(Buffer.isBuffer(sealed), false);
  assert.equal(Buffer.isBuffer(await web.open(Buffer.from(sealed), Buffer.from(secretKey))), false);
});

// ---- how the package hands the entries out ----

test("require() of the WebAssembly entry works", async () => {
  const cjs = require("../dist/web.cjs");
  const { publicKey, secretKey } = await cjs.generateKeypair();
  const sealed = await cjs.seal(text("from require()"), publicKey);
  assert.equal(Buffer.from(await web.open(sealed, secretKey)).toString(), "from require()");
});

test("the package name resolves to each entry", () => {
  assert.equal(require.resolve("pqc-vault/web"), require.resolve("../dist/web.cjs"));
  assert.equal(require.resolve("pqc-vault"), require.resolve("../dist/index.cjs"));
  assert.equal(import.meta.resolve("pqc-vault/web"), new URL("../dist/web.mjs", import.meta.url).href);
});

test("the WebAssembly entry does not load the native addon or any Node module", () => {
  for (const file of ["web.mjs", "web.cjs"]) {
    const source = readFileSync(new URL(`../dist/${file}`, import.meta.url), "utf8");
    assert.doesNotMatch(source, /binding\.js|node:|require\(["'][^"']|\bBuffer\b|\bprocess\./, file);
    assert.doesNotMatch(source, /import\.meta|new URL\(/, file);
  }
});

test("a bundler that builds for a browser gets a clear refusal for the Node.js entry", () => {
  const script = `
    const run = async (vault) => {
      const names = ["generateKeypair", "seal", "open", "generateSigningKeypair", "sign", "verify", "publicKeyFromSecret"];
      const out = [];
      for (const name of names) {
        try { await vault[name](); out.push(name + ": resolved"); }
        catch (e) { out.push([e instanceof vault.PqcVaultError, e.code, /pqc-vault\\/web/.test(e.message)].join()); }
      }
      return [...new Set(out)].join(";");
    };
    Promise.all([import("pqc-vault").then(run), run(require("pqc-vault"))]).then((r) => console.log(r.join("|")));
  `;
  const output = execFileSync(process.execPath, ["--conditions=browser", "-e", script], {
    cwd: new URL("..", import.meta.url),
    encoding: "utf8",
  });
  assert.equal(output.trim(), "true,ERR_PQC_UNSUPPORTED,true|true,ERR_PQC_UNSUPPORTED,true");
});

test("the test hook is not part of the public API", () => {
  assert.equal("__testPanic" in web, false);
  for (const file of ["web.d.ts", "web.d.mts"]) {
    assert.doesNotMatch(readFileSync(new URL(`../dist/${file}`, import.meta.url), "utf8"), /__testPanic/);
  }
});
