#!/usr/bin/env node
// The pictures and the measurements of the React and Angular tutorials, taken
// from the sample projects as they run.
//
//   node scripts/tutorial-media.mjs              screenshots and measurements
//   node scripts/tutorial-media.mjs --measure    measurements only
//   node scripts/tutorial-media.mjs --sizes      the sizes only
//
// Before it, in examples/react and in examples/angular:
//
//   npm install && npm run keys && npm run build
//   npx playwright install chromium firefox webkit     (once, in one of them)
//
// Screenshots: the built page of each sample, served by its own server.mjs, in
// Chromium. One with the message typed and one after it was delivered. They
// are written to site/shots/, and a page shows one with ![caption](shot:name "what it shows").
//
// Measurements, printed as JSON: what the page posted and what the server
// answered (the numbers of the figures "browser-flow" and "browser-wire" in
// scripts/figures.mjs), and how long the first call and the later calls take
// in Chromium, Firefox and WebKit (the figure "browser-timing"), and the size
// of what each built page loads when it opens and when the form is first sent
// (the figure "browser-load").

import { spawn } from "node:child_process";
import { mkdirSync, readFileSync, readdirSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const sample = (name) => join(root, "examples", name);
// The browsers and the library are the ones the React sample installed.
const require = createRequire(join(sample("react"), "package.json"));
const playwright = require("playwright");
const native = require("pqc-vault");

const MESSAGE = "IBAN ES91 2100 0418 4502 0005 1332";
const SHOTS = join(root, "site", "shots");
const measureOnly = process.argv.includes("--measure");

/** Starts server.mjs of a sample on a free port and resolves to its address. */
function serve(name) {
  const child = spawn(process.execPath, ["--env-file=.env", "server.mjs"], {
    cwd: sample(name),
    env: { ...process.env, PORT: "0" },
  });
  let log = "";
  return new Promise((resolve, reject) => {
    child.stdout.on("data", (chunk) => {
      log += chunk;
      const found = /http:\/\/127\.0\.0\.1:\d+/.exec(log);
      if (found) resolve({ origin: found[0], stop: () => child.kill(), log: () => log });
    });
    child.stderr.on("data", (chunk) => (log += chunk));
    child.on("exit", (code) => reject(new Error(`${name}: server.mjs stopped (${code}): ${log}`)));
  });
}

/** The page of a sample: typed, sent, and what crossed the network. */
async function capture(name) {
  const server = await serve(name);
  const browser = await playwright.chromium.launch();
  try {
    const page = await browser.newPage({ viewport: { width: 720, height: 560 }, deviceScaleFactor: 2 });
    await page.goto(server.origin);
    await page.getByLabel("Message").fill(MESSAGE);

    // The card of the page and a margin of its background around it.
    const clip = async () => {
      const box = await page.locator("main").boundingBox();
      const margin = 20;
      return { x: box.x - margin, y: box.y - margin, width: box.width + 2 * margin, height: box.height + 2 * margin };
    };
    const shot = async (file) => {
      if (measureOnly) return;
      mkdirSync(SHOTS, { recursive: true });
      await page.screenshot({ path: join(SHOTS, file), clip: await clip() });
    };
    await shot(`${name}-form.png`);

    const posted = page.waitForRequest((request) => request.url().endsWith("/api/messages"));
    await page.getByRole("button", { name: "Send encrypted" }).click();
    const request = await posted;
    const response = await request.response();
    const answer = await response.body();
    const outcome = await page.locator('form [role="status"]').textContent();
    // The pointer leaves the button, so the picture shows it at rest.
    await page.mouse.move(0, 0);
    await shot(`${name}-delivered.png`);

    const body = request.postDataBuffer();
    return {
      typed: Buffer.byteLength(MESSAGE),
      request: {
        method: request.method(),
        path: new URL(request.url()).pathname,
        contentType: request.headers()["content-type"],
        bytes: body.length,
        firstBytes: body.subarray(0, 6).toString("hex"),
        containsTheText: body.includes(Buffer.from("IBAN")),
      },
      response: { status: response.status(), bytes: answer.length },
      page: outcome,
      server: server.log().split("\n").filter((line) => line.startsWith("opened")),
    };
  } finally {
    await browser.close();
    server.stop();
  }
}

/**
 * What a built page loads: the files its index.html names, when it opens, and
 * the other scripts, which are the library, when the form is first sent.
 * In kB of 1000 bytes, as the build tools print them, as built and gzipped.
 */
function sizes(dist) {
  const html = readFileSync(join(dist, "index.html"), "utf8");
  const named = Array.from(html.matchAll(/(?:src|href)="\/?([^"]+\.(?:js|css))"/g), (found) => found[1]);
  const all = readdirSync(dist, { recursive: true })
    .map((file) => String(file).replace(/\\/g, "/"))
    .filter((file) => /\.(js|css)$/.test(file));
  const total = (files) => {
    const kB = (bytes) => Math.round(bytes / 10) / 100;
    const contents = files.map((file) => readFileSync(join(dist, file)));
    return {
      files,
      kB: kB(contents.reduce((sum, content) => sum + content.length, 0)),
      gzipKB: kB(contents.reduce((sum, content) => sum + gzipSync(content).length, 0)),
    };
  };
  return { whenThePageOpens: total(named), whenTheFormIsFirstSent: total(all.filter((file) => !named.includes(file))) };
}

/** The first call and the later calls of pqc-vault/web, in one browser. */
async function time(browserName, rounds) {
  const library = readFileSync(join(sample("react"), "node_modules", "pqc-vault", "dist", "web.mjs"));
  const { publicKey, secretKey } = await native.generateKeypair();
  const page = `<!doctype html><meta charset="utf-8"><title>timing</title>`;
  // Cross-origin isolation gives the page a finer clock.
  const headers = { "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Embedder-Policy": "require-corp" };
  const server = createServer((request, response) => {
    if (request.url === "/web.mjs") return response.writeHead(200, { "Content-Type": "text/javascript", ...headers }).end(library);
    response.writeHead(200, { "Content-Type": "text/html", ...headers }).end(page);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;

  const browser = await playwright[browserName].launch();
  const first = [];
  const seal = [];
  const open = [];
  try {
    for (let round = 0; round < rounds; round += 1) {
      // A new context every time: nothing compiled is left from the round before.
      const context = await browser.newContext();
      const tab = await context.newPage();
      await tab.goto(origin);
      const result = await tab.evaluate(
        async ([publicKey, secretKey]) => {
          const vault = await import("/web.mjs");
          const key = Uint8Array.from(publicKey);
          const secret = Uint8Array.from(secretKey);
          const data = crypto.getRandomValues(new Uint8Array(1024));

          const start = performance.now();
          const sealed = await vault.seal(data, key);
          const first = performance.now() - start;

          const times = 200;
          let begin = performance.now();
          for (let i = 0; i < times; i += 1) await vault.seal(data, key);
          const seal = (performance.now() - begin) / times;
          begin = performance.now();
          for (let i = 0; i < times; i += 1) await vault.open(sealed, secret);
          const open = (performance.now() - begin) / times;
          return { first, seal, open };
        },
        [Array.from(publicKey), Array.from(secretKey)],
      );
      first.push(result.first);
      seal.push(result.seal);
      open.push(result.open);
      await context.close();
    }
    const summary = (values) => {
      const sorted = [...values].sort((a, b) => a - b);
      const round = (value) => Math.round(value * 100) / 100;
      return { min: round(sorted[0]), median: round(sorted[Math.floor(sorted.length / 2)]), max: round(sorted[sorted.length - 1]) };
    };
    return { version: browser.version(), rounds, firstCallMs: summary(first), sealMs: summary(seal), openMs: summary(open) };
  } finally {
    await browser.close();
    server.close();
  }
}

const report = { library: require("pqc-vault/package.json").version, message: MESSAGE, samples: {}, load: {}, timing: {} };
for (const name of ["react", "angular"]) report.samples[name] = await capture(name);
report.load.react = sizes(join(sample("react"), "dist"));
report.load.angular = sizes(join(sample("angular"), "dist", "example", "browser"));
if (process.argv.includes("--sizes")) {
  console.log(JSON.stringify(report.load, null, 2));
  process.exit(0);
}
for (const name of ["chromium", "firefox", "webkit"]) report.timing[name] = await time(name, 9);
console.log(JSON.stringify(report, null, 2));
if (!measureOnly) console.log(`screenshots written to ${SHOTS}`);
