---
key: angular-tutorial
slug: post-quantum-encryption-angular
sample: examples/angular
headline: Post-quantum encryption in Angular: a service that encrypts in the browser
title: Post-quantum encryption in Angular: step-by-step tutorial
description: Post-quantum encryption in Angular. A service seals a form in the browser with X25519 and ML-KEM-768, HttpClient sends the bytes, and the server opens them.
tagline: An Angular service that encrypts what the user types before it leaves the page, with signals, HttpClient and a lazy chunk.
about: Angular (web framework) | https://en.wikipedia.org/wiki/Angular_(web_framework)
---

## What you will build {#goal}

An Angular application in which a form is encrypted inside the browser, so that only your server can read it. A service seals the text with the server's public key, sends the sealed bytes with `HttpClient` and checks a signed receipt. The server opens the message with a secret key that never reaches the browser.

![The form of the sample, with a message typed and not sent yet.](shot:angular-form "Screenshot of the sample page, titled pqc-vault in Angular. Under a sentence that says that what you type is encrypted in this page with the server's public key, a box named Message holds the text IBAN ES91 2100 0418 4502 0005 1332, and under it there is a button, Send encrypted.")

The encryption is hybrid post-quantum: X25519 and ML-KEM-768 agree on the key and AES-256-GCM encrypts the text. In the browser it runs as WebAssembly, compiled from the same Rust code as the Node.js package. Every file on this page is part of a [sample project in the repository](https://github.com/cjmont/pqc-vault/tree/main/examples/angular), built with Angular 22.3, with a test that drives it in a real browser.

![What the page and the server do, in order, when the user sends the form.](figure:browser-flow-angular)

## Step 1: install {#install}

```bash
npm install pqc-vault
```

The package has two entries. They take the same arguments and write the same bytes, so what one seals the other opens.

| Entry | Runs in | What it is | Returns |
| --- | --- | --- | --- |
| `pqc-vault` | Node.js 20 and newer | A native addon | `Buffer` |
| `pqc-vault/web` | Browsers and web workers | WebAssembly | `Uint8Array` |

An Angular application imports `pqc-vault/web`. There is nothing to add to `angular.json`: no asset to copy, no loader and no call to initialise it. The WebAssembly travels inside the JavaScript module and starts on the first call.

## Step 2: create the keys {#keys}

Two key pairs, created once by a script that runs in Node.js. One pair encrypts and the other signs receipts. The public keys go to a TypeScript file that the application compiles. The secret keys go to `.env`, which only the server reads.

```mjs
// Writes the keys of this copy of the sample. Run it once.
//
// src/app/keys.ts gets the two public keys: it is compiled into the bundle,
// which is where public keys belong. .env gets the two secret keys: only
// server.mjs reads it, and nothing under src/ ever imports it.
import { existsSync, writeFileSync } from "node:fs";

import { generateKeypair, generateSigningKeypair } from "pqc-vault";

if (existsSync(".env")) {
  console.error(".env already exists: delete it to make new keys (what was sealed to the old ones stays sealed)");
  process.exit(1);
}

const vault = await generateKeypair();
const receipt = await generateSigningKeypair();

writeFileSync(
  "src/app/keys.ts",
  [
    "// Written by scripts/generate-keys.mjs. Public keys, base64.",
    `export const VAULT_PUBLIC_KEY = "${vault.publicKey.toString("base64")}";`,
    `export const RECEIPT_PUBLIC_KEY = "${receipt.publicKey.toString("base64")}";`,
    "",
  ].join("\n"),
);
writeFileSync(
  ".env",
  [
    `VAULT_SECRET_KEY=${vault.secretKey.toString("base64")}`,
    `RECEIPT_SECRET_KEY=${receipt.secretKey.toString("base64")}`,
    "",
  ].join("\n"),
  { mode: 0o600 },
);
console.log("wrote src/app/keys.ts (two public keys for the page) and .env (two secret keys for the server)");
```

An Angular application has no environment variables in the browser: what it needs is compiled in. That makes the border easy to see. Whatever is under `src/` reaches the browser, and a secret key must never be there. A public key is not a secret, and all it lets a reader do is encrypt messages to your server.

## Step 3: a service that encrypts {#service}

Components should not handle keys. One service holds them and has one method that says what the application does: send a message that only the server can read.

```ts
import { HttpClient } from "@angular/common/http";
import { Service, inject } from "@angular/core";
import { firstValueFrom } from "rxjs";

import { RECEIPT_PUBLIC_KEY, VAULT_PUBLIC_KEY } from "./keys";

const encoder = new TextEncoder();

// What this sealed message is for. The server opens with the same bytes, so a
// message sealed for this form cannot be replayed into another endpoint.
const PURPOSE = encoder.encode("example/contact-form/v1");
// What the server signs its receipts for.
const RECEIPT = encoder.encode("example/receipt/v1");

function fromBase64(text: string): Uint8Array {
  return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}

/**
 * Everything the page does with pqc-vault. Components inject this service and
 * never touch a key.
 */
@Service()
export class Vault {
  private readonly http = inject(HttpClient);

  // Public keys, compiled into the bundle: the page trusts them exactly as
  // much as it trusts its own code.
  private readonly vaultKey = fromBase64(VAULT_PUBLIC_KEY);
  private readonly receiptKey = fromBase64(RECEIPT_PUBLIC_KEY);

  // Loaded on first use: the WebAssembly becomes a chunk of its own and stays
  // out of the initial bundle, and of its size budget.
  private readonly library = () => import("pqc-vault/web");

  /**
   * Encrypts `message` to the server, sends it and checks the receipt.
   * Resolves to the number of bytes that travelled; rejects if the server
   * refused the message or its receipt is not valid.
   */
  async send(message: string): Promise<number> {
    const { seal, verify } = await this.library();

    const sealed = await seal(encoder.encode(message), this.vaultKey, { aad: PURPOSE });
    const receipt = await firstValueFrom(
      this.http.post("/api/messages", sealed.buffer, {
        headers: { "Content-Type": "application/octet-stream" },
        responseType: "arraybuffer",
      }),
    );

    // The answer is a signature over what was sent. Checking it against the
    // key in the bundle tells this page that the holder of the signing key
    // received these exact bytes, whatever relayed them.
    const valid = await verify(sealed, new Uint8Array(receipt), this.receiptKey, { context: RECEIPT });
    if (!valid) throw new Error("the receipt is not valid");
    return sealed.length;
  }
}
```

What to notice in the service:

- **`@Service()`** registers the class for the whole application, and `inject()` gives it `HttpClient`. On an Angular version without that decorator, `@Injectable({ providedIn: "root" })` does the same.
- **The import is inside a function.** The Angular build puts the library in a lazy chunk of its own, 292 kB. The initial bundle of the sample stays at 137 kB, well inside its budget, and the browser downloads the library when the user first sends the form.
- **`HttpClient` sends and receives bytes.** The body is the `ArrayBuffer` of the sealed message and `responseType: "arraybuffer"` returns the receipt as bytes.
- **`aad` and `context` say what the bytes are for.** The server uses the same values, so a message sealed for this form does not open at another endpoint.
- **`verify` resolves to `false`** for a signature that is not valid. It does not throw, so the service turns that into an error.

## Step 4: call it from the component {#component}

The component injects the service and keeps the state of the form in a signal. The work starts in the handler of the submit event, because it happens when the user presses the button.

```ts
import { HttpErrorResponse } from "@angular/common/http";
import { Component, inject, signal } from "@angular/core";

import { Vault } from "./vault";

type State =
  | { status: "idle" }
  | { status: "sending" }
  | { status: "delivered"; bytes: number }
  | { status: "failed"; reason: string };

@Component({
  selector: "app-root",
  template: `
    <main>
      <h1>pqc-vault in Angular</h1>
      <p>
        What you type is encrypted in this page with the server's public key (X25519 + ML-KEM-768). Only the
        server holds the key that opens it.
      </p>
      <form (submit)="send($event, message.value)">
        <label for="message">Message</label>
        <textarea id="message" #message required rows="4"></textarea>
        <button type="submit" [disabled]="state().status === 'sending'">
          {{ state().status === "sending" ? "Encrypting and sending" : "Send encrypted" }}
        </button>
        @let current = state();
        @if (current.status === "delivered") {
          <p role="status">Delivered: {{ current.bytes }} encrypted bytes, receipt verified.</p>
        }
        @if (current.status === "failed") {
          <p role="alert">Not delivered: {{ current.reason }}</p>
        }
      </form>
    </main>
  `,
})
export class App {
  private readonly vault = inject(Vault);

  protected readonly state = signal<State>({ status: "idle" });

  // The handler of the submit event: the encryption is caused by the user
  // pressing the button. Setting the signal is what tells Angular to render.
  protected async send(event: Event, message: string): Promise<void> {
    event.preventDefault();
    this.state.set({ status: "sending" });
    try {
      this.state.set({ status: "delivered", bytes: await this.vault.send(message) });
    } catch (error) {
      this.state.set({ status: "failed", reason: reasonOf(error) });
    }
  }
}

function reasonOf(error: unknown): string {
  if (error instanceof HttpErrorResponse) return `the server answered ${error.status}`;
  // The message of a PqcVaultError is generic and safe to show.
  return error instanceof Error ? error.message : "unexpected error";
}
```

The sample runs without zone.js, which is the default of a new Angular application. The encryption is asynchronous, and the view updates when it ends because the handler writes to a signal. The message of a `PqcVaultError` is fixed text that never contains keys or data, so it can be shown as it is.

## Step 5: open the message on the server {#server}

The server uses the other entry, `pqc-vault`, with the secret keys from its environment. It can be any backend: the sealed bytes are the same format in the Node.js, Python, Java and Rust packages. This is the handler of the sample server, in Node.js:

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

When it starts, the server also checks that each secret key is the pair of the public key in `src/app/keys.ts`, so a wrong key stops the deployment and not the first user.

For the message of the first picture, 34 bytes of text, the request carries 1189 bytes and the answer 3379. The test of the sample checks that the text is not among the bytes of the request.

![The bytes of the request and of the answer of the sample, by kind.](figure:browser-wire)

## Content-Security-Policy {#csp}

The server of the sample sends this policy with the page. It allows scripts of its own origin and WebAssembly, and nothing else:

```mjs
const POLICY = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "object-src 'none'",
  // Angular's index.html has <base href="/">.
  "base-uri 'self'",
  "frame-ancestors 'none'",
].join("; ");
```

`'wasm-unsafe-eval'` lets the page compile WebAssembly. Despite its name it does not allow `eval()`. Without it, a page that has a `script-src` policy cannot start the library, and every call rejects with the code `ERR_PQC_WASM_UNAVAILABLE`.

The component of the sample has no styles of its own. Angular adds the styles of a component to the page as inline style elements, which a policy like this one blocks unless they carry a nonce. The security guide of Angular explains how to give it one.

The look of the sample is one global style sheet, `src/styles.css`, which is a file of the same origin. By default, a production build of Angular copies the critical part of that file into the page as an inline style and adds an inline script that loads the rest, and this policy blocks both. The `angular.json` of the sample turns that off:

```json
"optimization": { "scripts": true, "styles": { "minify": true, "inlineCritical": false }, "fonts": true },
```

## Running it {#run}

```bash
git clone https://github.com/cjmont/pqc-vault
cd pqc-vault/examples/angular
npm install
npm run keys
npm run build
npm start
```

Open the address that `npm start` prints, type a message and send it. The page answers with the number of bytes that travelled, which is the length of the text plus 1155, and says that the receipt was verified.

![After sending: the form says how many bytes travelled and that the receipt was verified.](shot:angular-delivered "Screenshot of the sample page, titled pqc-vault in Angular, after pressing Send encrypted. The box named Message still holds the text and, under the button, a line says Delivered: 1189 encrypted bytes, receipt verified.")

For development, leave `npm start` running and run `npm run dev` in another terminal. `ng serve` serves the page and forwards `/api` to the server, as `proxy.conf.json` says. `npm test` drives both setups in Chromium with Playwright. The Angular CLI 22 asks for Node.js 22.22.3 or newer.

## Size and speed {#performance}

Measured with pqc-vault {{version}} on one desktop computer. The times change with the machine.

| | Measured |
| --- | --- |
| The page as it opens: Angular, the application and the two public keys | 137 kB, 48 kB gzipped |
| Library chunk, loaded on first use | 292 kB, 215 kB gzipped |
| First call in a new page, which starts the WebAssembly | 15 ms in Chromium 161, 16 ms in Firefox 162, 59 ms in WebKit 27.2 |
| `seal` or `open` of 1 KiB after the first call | under half a millisecond |
| What `seal` adds to a message | 1155 bytes |
| A receipt, which is a hybrid signature | 3379 bytes |

![What the page of the sample downloads when it opens, and when the form is first sent.](figure:browser-load-angular)

![The first call in a new page and the calls after it, in three browsers.](figure:browser-timing)

## Using it securely {#security}

- **Secret keys stay on the server.** Everything under `src/` is public. The page encrypts and verifies, the server decrypts and signs.
- **The page is as trustworthy as its code.** The public key arrives with the JavaScript. Whoever can change the files you serve can change the key or read the form before it is encrypted. This protects the message from everything between the browser and the service that opens it.
- **Sealing does not say who sent the message.** Anyone can seal to a public key. Authenticate the user as in any other request, and limit the size of the body. The sample accepts at most 64 KiB.
- **Keep HTTPS.** TLS authenticates the server that delivers the page and the key.
- **Do not log the text.** Not in the page, not on the server, not in error reports.

The [React tutorial]({{page:react-tutorial}}) explains each of these rules in more detail. They are the same in every framework.

## Frequently asked questions {#faq}

### Can I use post-quantum encryption in Angular?

Yes. `pqc-vault/web` runs in the browser as WebAssembly and gives an Angular application hybrid encryption with X25519 and ML-KEM-768 and signatures with Ed25519 and ML-DSA-65. Import it in a service and call it from an event handler.

### Do I have to change angular.json to load the WebAssembly?

No. The WebAssembly is inside the JavaScript module, so there is no asset to declare and no custom builder. The sample uses the default application builder of Angular 22.

### Does it count against the bundle budget?

Not against the initial budget when it is imported with `import("pqc-vault/web")` inside a method. It becomes a lazy chunk of 292 kB. A static import at the top of a file would put it in the initial bundle.

### Does it work without zone.js?

Yes. The sample is zoneless. The functions return promises, and the component writes the result to a signal, which is what makes Angular render.

### How do I send the encrypted bytes with HttpClient?

Pass the `ArrayBuffer` of the sealed message as the body, with the content type `application/octet-stream`, and ask for `responseType: "arraybuffer"` to read bytes back.

### Why does every call fail with ERR_PQC_WASM_UNAVAILABLE?

The Content-Security-Policy of the page does not allow WebAssembly. Add `'wasm-unsafe-eval'` to `script-src`.

## Sources {#sources}

- [Sample project: examples/angular](https://github.com/cjmont/pqc-vault/tree/main/examples/angular), with the files of this page and a test in a real browser
- [pqc-vault in the browser]({{page:browser-guide}}): the web entry, its loading, its errors and its limits
- [pqc-vault documentation]({{page:index}}): the full API, sizes and error codes
- Angular, [Creating and using services](https://angular.dev/guide/di/creating-and-using-services)
- Angular, [Making HTTP requests](https://angular.dev/guide/http/making-requests)
- Angular, [Signals](https://angular.dev/guide/signals)
- Angular, [Security](https://angular.dev/best-practices/security) and [Installation](https://angular.dev/installation)
- MDN, [Content-Security-Policy: script-src](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
