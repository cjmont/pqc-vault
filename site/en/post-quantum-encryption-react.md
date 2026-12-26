---
key: react-tutorial
slug: post-quantum-encryption-react
sample: examples/react
headline: Post-quantum encryption in React: encrypt a form in the browser, securely
title: Post-quantum encryption in React: a secure tutorial
description: Use post-quantum encryption in React components. Seal a form in the browser with X25519 and ML-KEM-768, open it on the server and keep secret keys out of the bundle.
tagline: How a React component encrypts what the user types before it leaves the page, and the rules that keep it secure.
about: React | https://en.wikipedia.org/wiki/React_(software)
---

## What you will build {#goal}

A React form that encrypts what the user types inside the browser, so that only your server can read it. The page seals the text with the server's public key, sends the sealed bytes and checks a signed receipt. The server opens the message with a secret key that never reaches the browser.

![The form of the sample, with a message typed and not sent yet.](shot:react-form "Screenshot of the sample page, titled pqc-vault in React. Under a sentence that says that what you type is encrypted in this page with the server's public key, a box named Message holds the text IBAN ES91 2100 0418 4502 0005 1332, and under it there is a button, Send encrypted.")

The encryption is hybrid post-quantum: X25519 and ML-KEM-768 agree on the key and AES-256-GCM encrypts the text. In the browser it runs as WebAssembly, compiled from the same Rust code as the Node.js package. Every file on this page is part of a [sample project in the repository](https://github.com/cjmont/pqc-vault/tree/main/examples/react), built with React 19.3 and Vite 8, with a test that drives it in a real browser.

![What the page and the server do, in order, when the user sends the form.](figure:browser-flow-react)

## Why encrypt in the browser {#why}

HTTPS encrypts the connection, and that protection ends at the first machine that terminates TLS: a CDN, a load balancer, an API gateway. After that point the text can cross proxies, queues and logs in the clear. A message sealed in the page stays sealed through all of them, until it reaches the one service that holds the secret key.

It matters most for data that must stay confidential for years, such as identity documents, health records and bank details. Whether each TLS connection on the way uses a post-quantum key agreement depends on the browser and on every server in the path. A message sealed in the page does not depend on that. [Harvest now, decrypt later]({{page:harvest-now-decrypt-later}}) explains why recorded traffic is a risk today.

## Step 1: install {#install}

```bash
npm install pqc-vault
```

The package has two entries. They take the same arguments and write the same bytes, so what one seals the other opens.

| Entry | Runs in | What it is | Returns |
| --- | --- | --- | --- |
| `pqc-vault` | Node.js 20 and newer | A native addon | `Buffer` |
| `pqc-vault/web` | Browsers and web workers | WebAssembly | `Uint8Array` |

A React component imports `pqc-vault/web`. There is nothing to configure: no call to initialise it, no `.wasm` file to copy and no bundler plugin. The WebAssembly travels inside the JavaScript module and starts on the first call. Vite builds it as it is.

## Step 2: create the keys {#keys}

The sample uses two key pairs, created once by a script that runs in Node.js. The first pair encrypts: the page gets its public key and the server keeps its secret key. The second pair signs receipts: the server keeps its secret key and the page gets its public key to verify them.

```mjs
// Writes .env with the keys of this copy of the sample. Run it once.
//
// The two VITE_ values are public keys: Vite puts them in the bundle, which is
// where they belong. The other two are secret keys: only server.mjs reads
// them, and Vite never exposes a variable without the VITE_ prefix.
import { existsSync, writeFileSync } from "node:fs";

import { generateKeypair, generateSigningKeypair } from "pqc-vault";

if (existsSync(".env")) {
  console.error(".env already exists: delete it to make new keys (what was sealed to the old ones stays sealed)");
  process.exit(1);
}

const vault = await generateKeypair();
const receipt = await generateSigningKeypair();

writeFileSync(
  ".env",
  [
    `VITE_VAULT_PUBLIC_KEY=${vault.publicKey.toString("base64")}`,
    `VITE_RECEIPT_PUBLIC_KEY=${receipt.publicKey.toString("base64")}`,
    `VAULT_SECRET_KEY=${vault.secretKey.toString("base64")}`,
    `RECEIPT_SECRET_KEY=${receipt.secretKey.toString("base64")}`,
    "",
  ].join("\n"),
  { mode: 0o600 },
);
console.log("wrote .env: two public keys for the page, two secret keys for the server");
```

Vite exposes to the page only the variables whose name starts with `VITE_`. That prefix is the border: the two public keys cross it and the two secret keys do not. Keep `.env` out of the repository. In production the secret keys come from a secret manager.

A public key is not a secret. It can sit in the bundle, where anyone can read it. All it lets them do is encrypt messages to your server.

This declaration tells TypeScript about the two variables:

```ts
/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** The public key the page encrypts to (base64). */
  readonly VITE_VAULT_PUBLIC_KEY: string;
  /** The public key the page verifies receipts with (base64). */
  readonly VITE_RECEIPT_PUBLIC_KEY: string;
}
```

## Step 3: put the cryptography in one module {#module}

Components should not handle keys. One module holds them and exports two functions that say what the application does: seal a message for the server, and check a receipt.

```ts
// Everything the page does with pqc-vault, in one module. The components call
// these two functions and never touch a key.

import type { Bytes } from "pqc-vault/web";

const encoder = new TextEncoder();

// What this sealed message is for. The server opens with the same bytes, so a
// message sealed for this form cannot be replayed into another endpoint.
const PURPOSE = encoder.encode("example/contact-form/v1");
// What the server signs its receipts for.
const RECEIPT = encoder.encode("example/receipt/v1");

// Public keys travel with the bundle: the page trusts them exactly as much as
// it trusts its own code. They are public, so there is nothing to hide.
const VAULT_PUBLIC_KEY = fromBase64(import.meta.env.VITE_VAULT_PUBLIC_KEY);
const RECEIPT_PUBLIC_KEY = fromBase64(import.meta.env.VITE_RECEIPT_PUBLIC_KEY);

// Loaded on first use: the WebAssembly stays out of the first paint.
const vault = () => import("pqc-vault/web");

function fromBase64(text: string): Uint8Array {
  return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}

/** Encrypts `message` so that only the server can read it. */
export async function sealForServer(message: string): Promise<Bytes> {
  const { seal } = await vault();
  return seal(encoder.encode(message), VAULT_PUBLIC_KEY, { aad: PURPOSE });
}

/** Whether `receipt` is the server's signature over exactly these sealed bytes. */
export async function isReceiptFor(sealed: Uint8Array, receipt: Uint8Array): Promise<boolean> {
  const { verify } = await vault();
  return verify(sealed, receipt, RECEIPT_PUBLIC_KEY, { context: RECEIPT });
}
```

Three choices in this file matter:

- **The import is inside a function.** The bundler puts the library in a chunk of its own, 291 KB (214 KB gzipped), which the browser downloads when the user first sends the form and not with the page.
- **`aad` and `context` say what the bytes are for.** The server uses the same values, so a message sealed for this form does not open at another endpoint, and a receipt does not verify as anything else.
- **They are plain functions.** There is no hook, no provider and no state. They are asynchronous and do not depend on React.

## Step 4: encrypt in a form action {#component}

Encrypting and sending happens because the user pressed a button, so it belongs in the handler of that event. In React 19 the handler of a form is its `action`: React calls it with the fields of the form, and `useActionState` gives the component the result and a pending flag.

```tsx
import { useActionState } from "react";

import { isReceiptFor, sealForServer } from "./vault.ts";

type State =
  | { status: "idle" }
  | { status: "delivered"; bytes: number }
  | { status: "failed"; reason: string };

// A form action: React calls it on submit, with the fields of the form. The
// encryption is caused by the user pressing the button, so it belongs here and
// not in an Effect.
async function send(_previous: State, form: FormData): Promise<State> {
  const message = String(form.get("message") ?? "");
  try {
    const sealed = await sealForServer(message);
    const response = await fetch("/api/messages", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream" },
      body: sealed,
    });
    if (!response.ok) return { status: "failed", reason: `the server answered ${response.status}` };

    // The answer is a signature over what was sent. Checking it against the
    // key in the bundle tells this page that the holder of the signing key
    // received these exact bytes, whatever relayed them.
    const receipt = new Uint8Array(await response.arrayBuffer());
    if (!(await isReceiptFor(sealed, receipt))) {
      return { status: "failed", reason: "the receipt is not valid" };
    }
    return { status: "delivered", bytes: sealed.length };
  } catch (error) {
    // The message of a PqcVaultError is generic and safe to show.
    return { status: "failed", reason: error instanceof Error ? error.message : "unexpected error" };
  }
}

export function SecureForm() {
  const [state, action, pending] = useActionState(send, { status: "idle" });

  return (
    <form action={action}>
      <label htmlFor="message">Message</label>
      <textarea id="message" name="message" required rows={4} />
      <button type="submit" disabled={pending}>
        {pending ? "Encrypting and sending" : "Send encrypted"}
      </button>
      {state.status === "delivered" && (
        <p role="status">Delivered: {state.bytes} encrypted bytes, receipt verified.</p>
      )}
      {state.status === "failed" && <p role="alert">Not delivered: {state.reason}</p>}
    </form>
  );
}
```

What to notice in the component:

- **There is no Effect.** Nothing here runs because the component rendered. The React documentation puts the side effects of a user action in event handlers. In development, Strict Mode also runs every Effect one extra time, so an Effect that sends would send twice.
- **The action runs in the browser.** It is not a Server Function. The text is sealed before any request is made. A Server Function would receive the text in the clear and could only encrypt it afterwards.
- **`pending` disables the button** while the message is sealed and sent.
- **Failures are values.** The action returns the state to show. The message of a `PqcVaultError` is fixed text that never contains keys or data, so it can be shown as it is.
- **The receipt is checked before the page says "delivered".** `verify` resolves to `false` for a signature that is not valid. It does not throw, so its result has to be read.

If you manage the state yourself, call the same two functions from an `onSubmit` or `onClick` handler. Do not call them while the component renders: a component body can run many times, and it must not start requests.

## Step 5: open the message on the server {#server}

The server uses the other entry, `pqc-vault`, with the secret keys from its environment. When it starts, it checks that each secret key is the pair of the public key the page was built with, so that a wrong key stops the deployment and not the first user.

```mjs
import { open, publicKeyFromSecret, sign } from "pqc-vault";

const VAULT_SECRET_KEY = Buffer.from(process.env.VAULT_SECRET_KEY ?? "", "base64");
const RECEIPT_SECRET_KEY = Buffer.from(process.env.RECEIPT_SECRET_KEY ?? "", "base64");
// The same bytes the page uses (src/vault.ts).
const PURPOSE = Buffer.from("example/contact-form/v1");
const RECEIPT = Buffer.from("example/receipt/v1");

// Fail at start, not at the first request: the secret keys must be the ones
// that pair with the public keys the page was built with.
for (const [name, secret, published] of [
  ["VAULT", VAULT_SECRET_KEY, process.env.VITE_VAULT_PUBLIC_KEY],
  ["RECEIPT", RECEIPT_SECRET_KEY, process.env.VITE_RECEIPT_PUBLIC_KEY],
]) {
  const expected = (await publicKeyFromSecret(secret)).toString("base64");
  if (expected !== published) throw new Error(`${name}: the secret key does not pair with the public key in .env`);
}
```

This is the handler that receives the form. It opens the message, and answers with a signature over the sealed bytes it received:

```mjs
  if (pathname === "/api/messages" && request.method === "POST") {
    const sealed = await body(request);
    if (sealed === undefined) return response.writeHead(413).end();
    let message;
    try {
      message = await open(sealed, VAULT_SECRET_KEY, { aad: PURPOSE });
    } catch {
      // Not sealed to this server, changed on the way, or sealed for something
      // else. The reason is not told apart, and it is not echoed back.
      return response.writeHead(400).end();
    }
    // A real server stores or forwards the message here. The sample only
    // says that it could read it, and never logs what it says.
    console.log(`opened a message of ${message.length} bytes`);
    const receipt = await sign(sealed, RECEIPT_SECRET_KEY, { context: RECEIPT });
    return response.writeHead(200, { "Content-Type": "application/octet-stream" }).end(receipt);
  }
```

The server does not have to be Node.js. The sealed bytes are the same format in every pqc-vault package, so a service in Python, Java or Rust opens what the page sealed.

For the message of the first picture, 34 bytes of text, the request carries 1189 bytes and the answer 3379. The test of the sample checks that the text is not among the bytes of the request.

![The bytes of the request and of the answer of the sample, by kind.](figure:browser-wire)

## Using it securely {#security}

Encrypting in the page protects the message after it leaves the browser. It does not make the page itself trustworthy. These are the rules the sample follows.

### Secret keys stay on the server

Everything in the bundle, in `localStorage`, in a cookie that scripts can read or in React state is readable by every script that runs in the page. Ship public keys only. The page encrypts and verifies. The server decrypts and signs.

If a design needs the browser to decrypt, create the key in that browser with `generateKeypair()`, never send it anywhere, and accept that a script injected into the page can use it. Do not send a secret key from the server to the page.

### The page is as trustworthy as its code

The public key arrives with the JavaScript, from the same server. Whoever can change the files you serve can replace the key or read the form before it is encrypted. This is therefore not end-to-end encryption between two users. It protects the message from everything between the browser and the service that opens it, and not from that service or from whoever controls the page.

What lowers that risk is the usual work: few dependencies, no third-party scripts on the pages that handle sensitive data, and a Content-Security-Policy.

### Set a Content-Security-Policy

The server of the sample sends this policy with the page. It allows scripts of its own origin and WebAssembly, and nothing else:

```mjs
const POLICY = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
].join("; ");
```

`'wasm-unsafe-eval'` lets the page compile WebAssembly. Despite its name it does not allow `eval()`. Without it, a page that has a `script-src` policy cannot start the library, and every call rejects with the code `ERR_PQC_WASM_UNAVAILABLE`. Do not add `'unsafe-eval'` to fix that.

The style sheet of the sample is a file of the same origin, which `default-src 'self'` allows. Inline styles and inline scripts are not allowed.

### Sealing does not say who sent the message

The public key is public, so anyone can send your server a sealed message, with or without your page. Authenticate the user as you do for any other request, limit the size of the body, and validate the content after opening it. The sample accepts at most 64 KiB and answers 400 to anything that does not open, without saying why.

### Keep the plain text short lived

Do not write the text to logs, analytics or error reports, in the page or on the server. In the sample it lives in the form field and in a local variable of the action. The library wipes its own copies of keys and plain text from the WebAssembly memory when each call ends. JavaScript strings cannot be wiped, which is one more reason to keep them local.

## Running it {#run}

```bash
git clone https://github.com/cjmont/pqc-vault
cd pqc-vault/examples/react
npm install
npm run keys
npm run build
npm start
```

Open the address that `npm start` prints, type a message and send it. The page answers with the number of bytes that travelled, which is the length of the text plus 1155, and says that the receipt was verified. The terminal of the server says that it opened a message, and never what it said.

![After sending: the form says how many bytes travelled and that the receipt was verified. React empties the box when the action ends.](shot:react-delivered "Screenshot of the same page after pressing Send encrypted. The box named Message is empty again and, under the button, a line says Delivered: 1189 encrypted bytes, receipt verified.")

For development, leave `npm start` running and run `npm run dev` in another terminal. Vite serves the page with hot reload and forwards `/api` to the server. `npm test` drives both setups in Chromium with Playwright.

## Size and speed {#performance}

Measured with pqc-vault {{version}} on one desktop computer. The times change with the machine. The sizes do not.

| | Measured |
| --- | --- |
| The page as it opens: React, the application and the two public keys | 227 kB, 73 kB gzipped |
| Library chunk, loaded on first use | 292 kB, 215 kB gzipped |
| First call in a new page, which starts the WebAssembly | 15 ms in Chromium 161, 16 ms in Firefox 162, 59 ms in WebKit 27.2 |
| `seal` or `open` of 1 KiB after the first call | under half a millisecond |
| What `seal` adds to a message | 1155 bytes |
| A receipt, which is a hybrid signature | 3379 bytes |

![What the page of the sample downloads when it opens, and when the form is first sent.](figure:browser-load-react)

![The first call in a new page and the calls after it, in three browsers.](figure:browser-timing)

## Before production {#production}

- **Keep HTTPS.** Sealing does not replace it. TLS is what authenticates the server that delivers the code and the public key.
- **Plan the rotation.** A page that was loaded yesterday still holds yesterday's public key. Send a key identifier with each message and keep the previous secret key on the server while pages built with it may still be open.
- **Open as late as possible.** The service that holds the secret key does not have to be the web server. The web tier can store or forward the sealed bytes without being able to read them.
- **Authenticate and limit.** A sealed message is not proof of who sent it.
- **Keep the page clean.** Every script on the page can read the form. Review dependencies and keep third-party scripts off these pages.

## Frequently asked questions {#faq}

### Can I use post-quantum encryption in a React application?

Yes. `pqc-vault/web` runs in the browser as WebAssembly and gives React components hybrid encryption with X25519 and ML-KEM-768 and signatures with Ed25519 and ML-DSA-65. Import it in the module that holds your keys and call it from a form action or an event handler.

### Do I have to configure Vite to load the WebAssembly?

No. The WebAssembly is inside the JavaScript module, so there is no `.wasm` file to serve, no plugin and no call to initialise it. The sample builds with the default configuration of Vite 8.

### Should I encrypt inside useEffect?

No. Encrypt in the event that asks for it: a form action, `onSubmit` or `onClick`. An Effect runs because a component rendered, and in development Strict Mode runs it twice.

### Is it safe to keep a secret key in the browser?

Only if the key was created in that browser and you accept that any script in the page can use it. For data that goes to your server, the browser needs public keys only.

### Why does every call fail with ERR_PQC_WASM_UNAVAILABLE?

The page has a Content-Security-Policy that does not let WebAssembly start. Add `'wasm-unsafe-eval'` to `script-src`. The same code is returned by a browser without WebAssembly.

### Which browsers does it need?

A browser with WebAssembly and `DecompressionStream`. MDN lists `DecompressionStream` in Chrome since version 80, Firefox since 113 and Safari since 16.4. The tests of the library run in Chromium, Firefox and WebKit.

### What happens if I import "pqc-vault" in a component by mistake?

The bundle still builds. In the browser, the functions of that entry reject with `ERR_PQC_UNSUPPORTED` and a message that tells you to import `pqc-vault/web`.

## Sources {#sources}

- [Sample project: examples/react](https://github.com/cjmont/pqc-vault/tree/main/examples/react), with the files of this page and a test in a real browser
- [pqc-vault in the browser]({{page:browser-guide}}): the web entry, its loading, its errors and its limits
- [pqc-vault documentation]({{page:index}}): the full API, sizes and error codes
- React, [You Might Not Need an Effect](https://react.dev/learn/you-might-not-need-an-effect)
- React, [useActionState](https://react.dev/reference/react/useActionState) and [form](https://react.dev/reference/react-dom/components/form)
- React, [StrictMode](https://react.dev/reference/react/StrictMode)
- Vite, [Env Variables and Modes](https://vite.dev/guide/env-and-mode)
- MDN, [Content-Security-Policy: script-src](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src)
- MDN, [DecompressionStream](https://developer.mozilla.org/en-US/docs/Web/API/DecompressionStream)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
