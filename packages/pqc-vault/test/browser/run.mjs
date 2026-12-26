// The "pqc-vault/web" entry inside real browsers: Chromium, Firefox and WebKit,
// driven by Playwright. Every case of test/web/suite.mjs runs in a page whose
// Content-Security-Policy allows only its own scripts and WebAssembly, which
// is the policy the documentation recommends; then what a browser adds: a page
// that forbids WebAssembly, a web worker, and the page against the native
// build of this process.
//
//   npx playwright install chromium firefox webkit
//   node --test test/browser/run.mjs            (BROWSERS=chromium,firefox to choose)

import test, { after } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";

import { chromium, firefox, webkit } from "playwright";

import * as native from "../../dist/index.mjs";

const file = (path) => fileURLToPath(new URL(path, import.meta.url));
const vector = (name) => JSON.parse(readFileSync(file(`../../../../crates/pqc-vault-core/tests/vectors/${name}`), "utf8"));
const hooksBuilt = existsSync(file("../../dist/web.hooks.mjs"));

// ---- A server for the page, with the policy the address asks for ----

const POLICIES = {
  // What the documentation recommends for a page that uses pqc-vault/web.
  wasm: "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none'",
  // The same without WebAssembly.
  strict: "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'",
};
const FILES = {
  "/dist/web.mjs": ["../../dist/web.mjs", "text/javascript"],
  "/dist/web.hooks.mjs": ["../../dist/web.hooks.mjs", "text/javascript"],
  "/suite.mjs": ["../web/suite.mjs", "text/javascript"],
  "/page.mjs": ["page.mjs", "text/javascript"],
  "/worker.mjs": ["worker.mjs", "text/javascript"],
};
const PAGE = '<!doctype html><meta charset="utf-8"><title>loading</title><body><script type="module" src="/page.mjs"></script>';

const server = createServer((request, response) => {
  const url = new URL(request.url, "http://localhost");
  const policy = POLICIES[url.searchParams.get("csp")];
  const headers = policy ? { "Content-Security-Policy": policy } : {};
  const send = (type, body) => response.writeHead(200, { "Content-Type": type, ...headers }).end(body);
  if (url.pathname === "/") return send("text/html", PAGE);
  if (url.pathname === "/frame.html") return send("text/html", "<!doctype html><title>frame</title>");
  if (url.pathname === "/fixtures.json") {
    return send("application/json", JSON.stringify({ v014: vector("interop-0.1.4.json"), v020: vector("interop-0.2.0.json") }));
  }
  const found = FILES[url.pathname];
  if (found && existsSync(file(found[0]))) {
    // A worker is a document of its own: it gets the policy too.
    return send(found[1], readFileSync(file(found[0])));
  }
  response.writeHead(404).end();
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const origin = `http://127.0.0.1:${server.address().port}`;
after(() => server.close());

// ---- The browsers ----

const all = { chromium, firefox, webkit };
const chosen = (process.env.BROWSERS ?? "chromium,firefox,webkit").split(",").map((name) => name.trim());

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const unhex = (text) => Buffer.from(text, "hex");

for (const name of chosen) {
  test(name, async (t) => {
    assert.ok(all[name], `unknown browser ${name}`);
    const browser = await all[name].launch();
    t.after(() => browser.close());
    const version = browser.version();

    const openPage = async (csp) => {
      const page = await browser.newPage();
      const problems = [];
      page.on("pageerror", (error) => problems.push(String(error)));
      await page.goto(`${origin}/?csp=${csp}`);
      await page.waitForFunction(() => document.title === "ready", null, { timeout: 60_000 }).catch(() => {
        throw new Error(`the page did not start: ${problems.join("; ") || "no error reported"}`);
      });
      return page;
    };

    const page = await openPage("wasm");

    await t.test(`${name} ${version}: every case of the suite, under the recommended policy`, async (t) => {
      const names = await page.evaluate(() => window.pqc.names());
      assert.ok(names.length >= 23, `only ${names.length} cases`);
      for (const caseName of names) {
        await t.test(caseName, async () => {
          const problem = await page.evaluate((n) => window.pqc.run(n), caseName);
          assert.equal(problem, null);
        });
      }
    });

    await t.test(
      "a panic rejects the promise and the next call runs on a new instance",
      { skip: hooksBuilt ? false : "WebAssembly built without the test-hooks feature" },
      async () => {
        const hooksPage = await openPage("wasm");
        assert.equal(await hooksPage.evaluate(() => window.pqc.useHooks()), 1);
        const [caseName] = await hooksPage.evaluate(() => window.pqc.names());
        assert.equal(await hooksPage.evaluate((n) => window.pqc.run(n), caseName), null);
        await hooksPage.close();
      },
    );

    await t.test("the page and the native build read each other", async () => {
      const aad = hex(Buffer.from("record:42"));
      const context = hex(Buffer.from("login"));
      const message = Buffer.from("between a browser and Node.js");

      // Keys made in the page, used on both sides.
      const kem = await page.evaluate(() => window.pqc.keypair());
      const fromPage = await page.evaluate(([d, k, a]) => window.pqc.seal(d, k, a), [hex(message), kem.publicKey, aad]);
      assert.deepEqual(await native.open(unhex(fromPage), unhex(kem.secretKey), { aad: unhex(aad) }), message);
      const fromNode = await native.seal(message, unhex(kem.publicKey), { aad: unhex(aad) });
      assert.equal(await page.evaluate(([s, k, a]) => window.pqc.open(s, k, a), [hex(fromNode), kem.secretKey, aad]), hex(message));

      // Keys made natively, used on both sides.
      const nativeKem = await native.generateKeypair();
      const sealedInPage = await page.evaluate(([d, k, a]) => window.pqc.seal(d, k, a), [hex(message), hex(nativeKem.publicKey), aad]);
      assert.deepEqual(await native.open(unhex(sealedInPage), nativeKem.secretKey, { aad: unhex(aad) }), message);

      const signer = await page.evaluate(() => window.pqc.signingKeypair());
      const signedInPage = await page.evaluate(([m, k, c]) => window.pqc.sign(m, k, c), [hex(message), signer.secretKey, context]);
      assert.equal(await native.verify(message, unhex(signedInPage), unhex(signer.publicKey), { context: unhex(context) }), true);
      assert.equal(await native.verify(message, unhex(signedInPage), unhex(signer.publicKey)), false);
      const nativeSigner = await native.generateSigningKeypair();
      const signedInNode = await native.sign(message, nativeSigner.secretKey, { context: unhex(context) });
      const verifyInPage = (m) =>
        page.evaluate(([msg, s, k, c]) => window.pqc.verify(msg, s, k, c), [hex(m), hex(signedInNode), hex(nativeSigner.publicKey), context]);
      assert.equal(await verifyInPage(message), true);
      assert.equal(await verifyInPage(Buffer.from("another message")), false);
    });

    await t.test("it runs inside a web worker", async () => {
      assert.equal(await page.evaluate(() => window.pqc.worker()), "inside a worker");
    });

    await t.test("a policy without 'wasm-unsafe-eval' gives ERR_PQC_WASM_UNAVAILABLE, on every call", async () => {
      const strict = await openPage("strict");
      for (let i = 0; i < 2; i++) {
        const outcome = await strict.evaluate(() => window.pqc.attempt());
        assert.match(outcome, /^PqcVaultError: ERR_PQC_WASM_UNAVAILABLE .*'wasm-unsafe-eval'/);
      }
      await strict.close();
    });

    await t.test("it runs in a page without any policy", async () => {
      const plain = await openPage("none");
      // The timings first: they include the very first call of the page.
      const { first, seal, open } = await plain.evaluate(() => window.pqc.timings());
      assert.equal(await plain.evaluate(() => window.pqc.attempt()), "resolved 1222");
      t.diagnostic(
        `${name} ${version}: first call ${first.toFixed(0)} ms, seal ${seal.toFixed(2)} ms, open ${open.toFixed(2)} ms (1 KiB)`,
      );
      await plain.close();
    });
  });
}
