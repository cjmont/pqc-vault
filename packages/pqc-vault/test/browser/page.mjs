// Runs inside the page that test/browser/run.mjs opens. The policy of the page
// forbids inline scripts, so everything the tests need hangs from `window`.

import * as published from "/dist/web.mjs";
import { cases } from "/suite.mjs";

const hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
const unhex = (text) => Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const describe = (error) => `${error?.name}: ${error?.code ?? ""} ${error?.message ?? error}`;

const fixtures = await (await fetch("/fixtures.json")).json();

// A second realm: the constructors of a same-origin frame.
const frame = document.createElement("iframe");
frame.src = "/frame.html";
await new Promise((resolve) => {
  frame.addEventListener("load", resolve, { once: true });
  document.body.append(frame);
});
const foreign = { Uint8Array: frame.contentWindow.Uint8Array, Object: frame.contentWindow.Object };

let list = cases({ vault: published, fixtures, hooks: false, foreign });

window.pqc = {
  names: () => list.map(({ name }) => name),
  /** Runs one case; resolves to null, or to what went wrong. */
  async run(name) {
    try {
      await list.find((item) => item.name === name).run();
      return null;
    } catch (error) {
      return String(error?.message ?? error);
    }
  },
  /** Switches to the build with the test hooks and keeps only the panic case. */
  async useHooks() {
    const withHooks = await import("/dist/web.hooks.mjs");
    list = cases({ vault: withHooks, fixtures, hooks: true, foreign }).filter(({ name }) => name.includes("panic"));
    return list.length;
  },
  /** One call, reported as text: what a page sees when WebAssembly is forbidden. */
  async attempt() {
    try {
      const { publicKey } = await published.generateKeypair();
      return `resolved ${publicKey.length}`;
    } catch (error) {
      return describe(error);
    }
  },
  // The page against the native build that runs in the test process: bytes
  // cross as hexadecimal text.
  async keypair() {
    const { publicKey, secretKey } = await published.generateKeypair();
    return { publicKey: hex(publicKey), secretKey: hex(secretKey) };
  },
  async seal(data, publicKey, aad) {
    return hex(await published.seal(unhex(data), unhex(publicKey), { aad: unhex(aad) }));
  },
  async open(sealed, secretKey, aad) {
    return hex(await published.open(unhex(sealed), unhex(secretKey), { aad: unhex(aad) }));
  },
  async signingKeypair() {
    const { publicKey, secretKey } = await published.generateSigningKeypair();
    return { publicKey: hex(publicKey), secretKey: hex(secretKey) };
  },
  async sign(message, secretKey, context) {
    return hex(await published.sign(unhex(message), unhex(secretKey), { context: unhex(context) }));
  },
  verify(message, signature, publicKey, context) {
    return published.verify(unhex(message), unhex(signature), unhex(publicKey), { context: unhex(context) });
  },
  /** A round trip inside a module worker. */
  worker() {
    return new Promise((resolve, reject) => {
      const worker = new Worker("/worker.mjs", { type: "module" });
      worker.addEventListener("message", (event) => resolve(event.data), { once: true });
      worker.addEventListener("error", (event) => reject(new Error(event.message || "the worker failed")), { once: true });
    });
  },
  /** How long the first call takes (unpack, compile, start) and a later one. */
  async timings() {
    const start = performance.now();
    const { publicKey, secretKey } = await published.generateKeypair();
    const first = performance.now() - start;
    const data = new Uint8Array(1024).fill(7);
    const rounds = 50;
    let t = performance.now();
    let sealed;
    for (let i = 0; i < rounds; i++) sealed = await published.seal(data, publicKey);
    const seal = (performance.now() - t) / rounds;
    t = performance.now();
    for (let i = 0; i < rounds; i++) await published.open(sealed, secretKey);
    const open = (performance.now() - t) / rounds;
    return { first, seal, open };
  },
};
document.title = "ready";
