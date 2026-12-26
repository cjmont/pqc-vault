// The sample, end to end, in a real browser: the production build served by
// `next start`, and the same application under `next dev`.
//
//   npm run keys && npm run build && npx playwright install chromium && npm test
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { parseEnv } from "node:util";

import { chromium } from "playwright";
import { seal } from "pqc-vault/web";

const cwd = new URL("..", import.meta.url);
const env = parseEnv(readFileSync(new URL(".env.local", cwd), "utf8"));
const MESSAGE = "IBAN ES91 2100 0418 4502 0005 1332";

/** Starts Next.js and resolves to its address once it prints one. */
function next(t, args) {
  const child = spawn(process.execPath, ["node_modules/next/dist/bin/next", ...args], {
    cwd,
    env: { ...process.env, NEXT_TELEMETRY_DISABLED: "1" },
  });
  t.after(() => child.kill());
  return new Promise((resolve, reject) => {
    let output = "";
    const read = (chunk) => {
      output += chunk;
      const found = /http:\/\/(?:127\.0\.0\.1|localhost):\d+/.exec(output);
      if (found && /Ready/.test(output)) resolve(found[0]);
    };
    child.stdout.on("data", read);
    child.stderr.on("data", read);
    child.on("exit", (code) => reject(new Error(`next ${args.join(" ")} stopped (${code}): ${output}`)));
  });
}

/** Fills the form, sends it and returns what the page says and what it posted. */
async function submit(page, origin) {
  const problems = [];
  page.on("console", (message) => message.type() === "error" && problems.push(message.text()));
  page.on("pageerror", (error) => problems.push(String(error)));
  await page.goto(origin);
  const posted = page.waitForRequest((request) => request.url().endsWith("/api/messages"));
  await page.getByLabel("Message").fill(MESSAGE);
  await page.getByRole("button", { name: "Send encrypted" }).click();
  const body = (await posted).postDataBuffer();
  const outcome = await page.locator('form [role="status"], form [role="alert"]').textContent();
  return { outcome, body, problems };
}

test("the production build seals in the browser, opens on the server and verifies the receipt", async (t) => {
  const origin = await next(t, ["start", "--hostname", "127.0.0.1", "--port", "3187"]);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage();

  const response = await page.goto(origin);
  const policy = response.headers()["content-security-policy"];
  assert.match(policy, /script-src 'self' 'nonce-[^']+' 'strict-dynamic' 'wasm-unsafe-eval';/);
  assert.doesNotMatch(policy, /'unsafe-eval'|'unsafe-inline'/);

  const { outcome, body, problems } = await submit(page, origin);
  const sealedLength = Buffer.byteLength(MESSAGE) + 1155;
  assert.equal(outcome, `Delivered: ${sealedLength} encrypted bytes, receipt verified.`);
  assert.deepEqual(problems, []);

  // What crossed the network is a sealed message, not the text.
  assert.equal(body.length, sealedLength);
  assert.equal(body.subarray(0, 4).toString("latin1"), "PQCV");
  assert.equal(body.includes(Buffer.from("IBAN")), false);

  // The server refuses what was changed on the way, what was sealed for
  // another purpose, and what is not a sealed message at all.
  const post = (bytes) => fetch(`${origin}/api/messages`, { method: "POST", body: bytes }).then((r) => r.status);
  assert.equal(await post(body), 200);
  const changed = Buffer.from(body);
  changed[changed.length - 1] ^= 1;
  assert.equal(await post(changed), 400);
  const publicKey = Buffer.from(env.NEXT_PUBLIC_VAULT_PUBLIC_KEY, "base64");
  const text = new TextEncoder();
  assert.equal(await post(await seal(text.encode("x"), publicKey, { aad: text.encode("example/other-form/v1") })), 400);
  assert.equal(await post(await seal(text.encode("x"), publicKey)), 400);
  assert.equal(await post(text.encode("not a sealed message")), 400);
  assert.equal(await post(new Uint8Array(70_000)), 413);

  // A receipt that something on the way replaced is not accepted by the page.
  const forged = await browser.newPage();
  await forged.route("**/api/messages", (route) => route.fulfill({ status: 200, body: Buffer.alloc(3379, 1) }));
  assert.equal((await submit(forged, origin)).outcome, "Not delivered: the receipt is not valid");

  // No secret key reached the browser: not in the page, not in any script.
  const scripts = await page.evaluate(() => Array.from(document.scripts, (script) => script.src).filter(Boolean));
  const served = [await page.content(), ...(await Promise.all(scripts.map((src) => fetch(src).then((r) => r.text()))))];
  for (const secret of [env.VAULT_SECRET_KEY, env.RECEIPT_SECRET_KEY]) {
    assert.equal(served.some((text) => text.includes(secret.slice(0, 64))), false);
  }
  assert.equal(served.some((text) => text.includes(env.NEXT_PUBLIC_VAULT_PUBLIC_KEY.slice(0, 64))), true);
});

test("the same application works under next dev", async (t) => {
  const origin = await next(t, ["dev", "--hostname", "127.0.0.1", "--port", "3188"]);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const { outcome, problems } = await submit(await browser.newPage(), origin);
  assert.match(outcome, /^Delivered: \d+ encrypted bytes, receipt verified\.$/);
  assert.deepEqual(problems, []);
});
