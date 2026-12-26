// The sample, end to end, in a real browser: the production build served by
// server.mjs, and the same application under `ng serve`.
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
const env = parseEnv(readFileSync(new URL(".env", cwd), "utf8"));
const MESSAGE = "IBAN ES91 2100 0418 4502 0005 1332";

/** Starts a Node.js program of the sample and resolves to its address once it prints one. */
function start(t, args, extraEnv = {}) {
  const child = spawn(process.execPath, args, { cwd, env: { ...process.env, ...extraEnv } });
  t.after(() => child.kill());
  return new Promise((resolve, reject) => {
    let output = "";
    const read = (chunk) => {
      output += chunk;
      const found = /http:\/\/(?:127\.0\.0\.1|localhost):\d+/.exec(output.replace(/\x1b\[[0-9;]*m/g, ""));
      if (found) resolve(found[0]);
    };
    child.stdout.on("data", read);
    child.stderr.on("data", read);
    child.on("exit", (code) => reject(new Error(`${args.join(" ")} stopped (${code}): ${output}`)));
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

test("the built page seals, the server opens and the receipt verifies", async (t) => {
  const origin = await start(t, ["--env-file=.env", "server.mjs"], { PORT: "0" });
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage();

  const response = await page.goto(origin);
  assert.match(response.headers()["content-security-policy"], /script-src 'self' 'wasm-unsafe-eval'/);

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
  const publicKey = Buffer.from(/VAULT_PUBLIC_KEY = "([^"]+)"/.exec(readFileSync(new URL("src/app/keys.ts", cwd), "utf8"))[1], "base64");
  const text = new TextEncoder();
  assert.equal(await post(await seal(text.encode("x"), publicKey, { aad: text.encode("example/other-form/v1") })), 400);
  assert.equal(await post(await seal(text.encode("x"), publicKey)), 400);
  assert.equal(await post(text.encode("not a sealed message")), 400);
  assert.equal(await post(new Uint8Array(70_000)), 413);

  // A receipt that something on the way replaced is not accepted by the page.
  const forged = await browser.newPage();
  await forged.route("**/api/messages", (route) => route.fulfill({ status: 200, body: Buffer.alloc(3379, 1) }));
  assert.equal((await submit(forged, origin)).outcome, "Not delivered: the receipt is not valid");
});

test("the same application works under ng serve", async (t) => {
  await start(t, ["--env-file=.env", "server.mjs"], { PORT: "8787" });
  const origin = await start(t, ["node_modules/@angular/cli/bin/ng.js", "serve", "--port", "4279"], { NG_CLI_ANALYTICS: "false" });
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const { outcome, problems } = await submit(await browser.newPage(), origin);
  assert.match(outcome, /^Delivered: \d+ encrypted bytes, receipt verified\.$/);
  assert.deepEqual(problems, []);
});
