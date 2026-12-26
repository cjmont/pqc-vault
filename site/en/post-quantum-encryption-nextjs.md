---
key: nextjs-tutorial
slug: post-quantum-encryption-nextjs
sample: examples/nextjs
headline: Post-quantum encryption in Next.js: seal in the browser, open in a Route Handler
title: Post-quantum encryption in Next.js: App Router tutorial
description: Post-quantum encryption in Next.js with the App Router. A Client Component seals a form with ML-KEM-768 and a Route Handler opens it, from a project that runs.
tagline: Which part of a Next.js application encrypts, which part decrypts, and the three settings that make it build.
about: Next.js | https://en.wikipedia.org/wiki/Next.js
---

## What you will build {#goal}

A Next.js application with the App Router in which a form is encrypted inside the browser and opened by a Route Handler. The Client Component seals the text with the server's public key before any request is made. The Route Handler opens it with a secret key that exists only in the server process, and answers with a signed receipt that the page verifies.

The encryption is hybrid post-quantum: X25519 and ML-KEM-768 agree on the key and AES-256-GCM encrypts the text. Every file on this page is part of a [sample project in the repository](https://github.com/cjmont/pqc-vault/tree/main/examples/nextjs), built with Next.js 16.5 and React 19.3, with a test that drives the production build and the development server in a real browser.

## Where each part runs {#where}

pqc-vault has two entries, and a Next.js application uses both. They write the same bytes.

| Code | Runs in | Imports | Holds |
| --- | --- | --- | --- |
| Client Component and its form action | The browser | `pqc-vault/web` (WebAssembly) | Public keys |
| Route Handler, Server Component, Server Function | Node.js | `pqc-vault` (native addon) | Secret keys |

The rule that follows from the table: seal in the browser, open on the server. Sealing inside a Server Function would be too late for this purpose, because the arguments of a Server Function travel to the server first, so the text would leave the browser in the clear inside TLS.

## Step 1: install and configure {#install}

```bash
npm install pqc-vault server-only
```

The server entry loads a native addon, and Next.js has to be told not to bundle it. Without this setting, the build of a route that imports `pqc-vault` fails, with Turbopack and with webpack.

```ts
import type { NextConfig } from "next";

const config: NextConfig = {
  // "pqc-vault" loads a native addon. It is required from node_modules at run
  // time instead of being copied into the server bundle.
  serverExternalPackages: ["pqc-vault"],
};

export default config;
```

The browser entry, `pqc-vault/web`, needs no setting. The WebAssembly travels inside the JavaScript module and starts on the first call.

## Step 2: create the keys {#keys}

Two key pairs, created once by a script. One pair encrypts and the other signs receipts. The script writes `.env.local`:

```mjs
import { existsSync, writeFileSync } from "node:fs";

import { generateKeypair, generateSigningKeypair } from "pqc-vault";

if (existsSync(".env.local")) {
  console.error(".env.local already exists: delete it to make new keys (what was sealed to the old ones stays sealed)");
  process.exit(1);
}

const vault = await generateKeypair();
const receipt = await generateSigningKeypair();

writeFileSync(
  ".env.local",
  [
    `NEXT_PUBLIC_VAULT_PUBLIC_KEY=${vault.publicKey.toString("base64")}`,
    `NEXT_PUBLIC_RECEIPT_PUBLIC_KEY=${receipt.publicKey.toString("base64")}`,
    `VAULT_SECRET_KEY=${vault.secretKey.toString("base64")}`,
    `RECEIPT_SECRET_KEY=${receipt.secretKey.toString("base64")}`,
    "",
  ].join("\n"),
  { mode: 0o600 },
);
console.log("wrote .env.local: two public keys for the browser, two secret keys for the server");
```

The prefix is the border. Next.js writes the value of a `NEXT_PUBLIC_` variable into the browser bundle when it builds. A variable without the prefix exists only in the server process. The two public keys carry the prefix and the two secret keys do not. In production the secret keys come from the secret manager of your platform, and `.env.local` stays out of the repository.

Both sides agree on what a message and a receipt are for. A module without keys holds those two values, and both sides import it:

```ts
// What a sealed message and a receipt are for. The browser and the server use
// the same bytes: a message sealed for this form does not open anywhere else,
// and a signature made as a receipt does not verify as anything else.
const encoder = new TextEncoder();

export const PURPOSE = encoder.encode("example/contact-form/v1");
export const RECEIPT = encoder.encode("example/receipt/v1");
```

## Step 3: seal in a Client Component {#client}

One module holds what the browser does with pqc-vault. It imports `pqc-vault/web` and reads the two public keys.

```ts
// Everything the browser does with pqc-vault. Client Components call these
// two functions and never touch a key.
//
// The import is "pqc-vault/web": WebAssembly, the same in the browser and in
// the server render of a Client Component. "pqc-vault" is the native build and
// belongs to lib/vault-server.ts.
import type { Bytes } from "pqc-vault/web";

import { PURPOSE, RECEIPT } from "./purposes";

// Public keys. Next.js writes NEXT_PUBLIC_ values into the bundle at build
// time, so the page trusts them exactly as much as it trusts its own code.
const VAULT_PUBLIC_KEY = fromBase64(process.env.NEXT_PUBLIC_VAULT_PUBLIC_KEY ?? "");
const RECEIPT_PUBLIC_KEY = fromBase64(process.env.NEXT_PUBLIC_RECEIPT_PUBLIC_KEY ?? "");

// Loaded on first use: the WebAssembly stays out of the first load.
const vault = () => import("pqc-vault/web");

function fromBase64(text: string): Uint8Array {
  return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}

/** Encrypts `message` so that only the server can read it. */
export async function sealForServer(message: string): Promise<Bytes> {
  const { seal } = await vault();
  return seal(new TextEncoder().encode(message), VAULT_PUBLIC_KEY, { aad: PURPOSE });
}

/** Whether `receipt` is the server's signature over exactly these sealed bytes. */
export async function isReceiptFor(sealed: Uint8Array, receipt: Uint8Array): Promise<boolean> {
  const { verify } = await vault();
  return verify(sealed, receipt, RECEIPT_PUBLIC_KEY, { context: RECEIPT });
}
```

The component is a Client Component. Its form `action` is a function of the browser, with no `"use server"`, so React runs it in the page with the fields of the form:

```tsx
"use client";

import { useActionState } from "react";

import { isReceiptFor, sealForServer } from "@/lib/vault-client";

type State =
  | { status: "idle" }
  | { status: "delivered"; bytes: number }
  | { status: "failed"; reason: string };

// A form action: React calls it on submit, with the fields of the form. The
// encryption is caused by the user pressing the button, so it belongs here and
// not in an Effect. It runs in the browser: the text is sealed before it
// leaves the page.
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

The page is a Server Component that renders `<SecureForm />`. Next.js also renders a Client Component on the server for the first HTML. That is fine here: the module only decodes two public keys when it loads, and the action runs when a user submits, which happens in a browser.

## Step 4: open in a Route Handler {#server}

The module of the server reads the secret keys. `server-only` makes the build fail if a Client Component ever imports it.

```ts
// Everything the server does with pqc-vault. This module reads the secret
// keys, so it must never reach the browser: importing it from a Client
// Component fails the build.
import "server-only";

import { open, publicKeyFromSecret, sign } from "pqc-vault";

import { PURPOSE, RECEIPT } from "./purposes";

// No NEXT_PUBLIC_ prefix: these exist only in the server process.
const VAULT_SECRET_KEY = Buffer.from(process.env.VAULT_SECRET_KEY ?? "", "base64");
const RECEIPT_SECRET_KEY = Buffer.from(process.env.RECEIPT_SECRET_KEY ?? "", "base64");

// Checked once, on first use: each secret key must be the one that pairs with
// the public key the browser bundle was built with.
const paired = Promise.all(
  [
    [VAULT_SECRET_KEY, process.env.NEXT_PUBLIC_VAULT_PUBLIC_KEY],
    [RECEIPT_SECRET_KEY, process.env.NEXT_PUBLIC_RECEIPT_PUBLIC_KEY],
  ].map(async ([secret, published]) => {
    const expected = (await publicKeyFromSecret(secret as Buffer)).toString("base64");
    if (expected !== published) throw new Error("a secret key does not pair with its public key");
  }),
);

/** Opens what the form sealed. Rejects if it was not sealed to this server, for this form. */
export async function openMessage(sealed: Uint8Array): Promise<string> {
  await paired;
  return (await open(sealed, VAULT_SECRET_KEY, { aad: PURPOSE })).toString("utf8");
}

/** A signature that says: this server received exactly these sealed bytes. */
export async function receiptFor(sealed: Uint8Array): Promise<Buffer> {
  await paired;
  return sign(sealed, RECEIPT_SECRET_KEY, { context: RECEIPT });
}
```

The Route Handler receives the sealed bytes, opens them and answers with the receipt:

```ts
import { PqcVaultError } from "pqc-vault";

import { openMessage, receiptFor } from "@/lib/vault-server";

const MAX_BODY = 64 * 1024;

export async function POST(request: Request) {
  const sealed = new Uint8Array(await request.arrayBuffer());
  if (sealed.length > MAX_BODY) return new Response(null, { status: 413 });

  let message: string;
  try {
    message = await openMessage(sealed);
  } catch (error) {
    // Not sealed to this server, changed on the way, or sealed for something
    // else. The reason is not told apart, and it is not echoed back.
    if (error instanceof PqcVaultError) return new Response(null, { status: 400 });
    throw error;
  }

  // A real application stores or forwards the message here. The sample only
  // says that it could read it, and never logs what it says.
  console.log(`opened a message of ${Buffer.byteLength(message)} bytes`);

  return new Response(new Uint8Array(await receiptFor(sealed)), {
    headers: { "Content-Type": "application/octet-stream" },
  });
}
```

The public key is public, so anyone can post a sealed message to this route. Authenticate the user as in any other route, and validate the content after opening it.

## Step 5: a Content-Security-Policy that allows WebAssembly {#csp}

A page with a `script-src` policy cannot start WebAssembly unless the policy says `'wasm-unsafe-eval'`. Without it, every call of `pqc-vault/web` rejects with the code `ERR_PQC_WASM_UNAVAILABLE`. The value allows WebAssembly and does not allow `eval()`.

The sample uses the pattern of the Next.js guide, a nonce per request set in `proxy.ts`, and adds that one value:

```ts
import { type NextRequest, NextResponse } from "next/server";

// The Content-Security-Policy of every page, with a fresh nonce per request:
// the pattern of the Next.js guide, plus 'wasm-unsafe-eval', which is what
// lets "pqc-vault/web" start its WebAssembly. It allows WebAssembly only; it
// does not bring eval() back.
export function proxy(request: NextRequest) {
  const nonce = Buffer.from(crypto.randomUUID()).toString("base64");
  const dev = process.env.NODE_ENV === "development";
  const policy = [
    "default-src 'self'",
    // React needs eval() in development only, to rebuild server stack traces.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic' 'wasm-unsafe-eval'${dev ? " 'unsafe-eval'" : ""}`,
    // The development overlay of Next.js adds inline styles of its own.
    `style-src 'self' ${dev ? "'unsafe-inline'" : `'nonce-${nonce}'`}`,
    "img-src 'self' blob: data:",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");

  const headers = new Headers(request.headers);
  headers.set("x-nonce", nonce);
  headers.set("Content-Security-Policy", policy);

  const response = NextResponse.next({ request: { headers } });
  response.headers.set("Content-Security-Policy", policy);
  return response;
}

export const config = {
  // Pages only: not the API, not the static files, not prefetches.
  matcher: [
    {
      source: "/((?!api|_next/static|_next/image|favicon.ico).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
```

A nonce changes with every request, so the pages have to be rendered per request. The layout asks for that:

```tsx
import type { Metadata } from "next";
import { connection } from "next/server";
import type { ReactNode } from "react";

export const metadata: Metadata = { title: "pqc-vault in Next.js" };

export default async function RootLayout({ children }: { children: ReactNode }) {
  // The policy carries a nonce that changes with every request (proxy.ts), so
  // pages are rendered per request: a page built once would carry a stale one.
  await connection();
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
```

## Running it {#run}

```bash
git clone https://github.com/cjmont/pqc-vault
cd pqc-vault/examples/nextjs
npm install
npm run keys
npm run build
npm start
```

Open the address that Next.js prints, type a message and send it. The page answers with the number of bytes that travelled, which is the length of the text plus 1155, and says that the receipt was verified. `npm run dev` runs the same application in development. `npm test` drives both in Chromium with Playwright, and also checks that neither secret key appears in anything the browser downloads.

## Before production {#production}

- **Keys are fixed at build time.** `NEXT_PUBLIC_` values are written into the bundle by `next build`. A new public key needs a new build, and the server must hold the matching secret key when that build is deployed.
- **Plan the rotation.** A page loaded before a deployment still holds the previous public key. Keep the previous secret key on the server for a while and send a key identifier with each message.
- **Use the Node.js runtime.** The server entry is a native addon, so it runs where Node.js runs. Platforms that run routes in another runtime cannot load it.
- **Keep the secret keys in the server only.** Never give one a `NEXT_PUBLIC_` name, and never return one from a Server Component as a prop of a Client Component.
- **Authenticate and limit.** A sealed message is not proof of who sent it. The sample accepts at most 64 KiB.

## Frequently asked questions {#faq}

### How do I use post-quantum encryption in Next.js?

Install `pqc-vault`, add it to `serverExternalPackages`, seal in a Client Component with `pqc-vault/web` and open in a Route Handler with `pqc-vault`. The public key goes in a `NEXT_PUBLIC_` variable and the secret key in a variable without that prefix.

### Why does the build fail when a route imports pqc-vault?

The server entry loads a native addon, which a bundler cannot copy into the server bundle. Add `serverExternalPackages: ["pqc-vault"]` to `next.config.ts` and Next.js loads the package from `node_modules` when it runs.

### Can I encrypt in a Server Action instead?

You can, and it protects the data from that point on, for example before it is stored. It does not protect the text on its way to the server, because the arguments of a Server Function are sent to the server before your code runs. To seal before the text leaves the browser, the code has to run in the browser.

### Which entry do I import in a Client Component?

`pqc-vault/web`. If a Client Component imports `pqc-vault` by mistake, the application still builds, and in the browser the functions reject with `ERR_PQC_UNSUPPORTED` and a message that names `pqc-vault/web`.

### Does it work with Turbopack and with webpack?

Yes. The sample was built and run with both. The browser entry needs no loader or plugin in either.

### Why does every call fail with ERR_PQC_WASM_UNAVAILABLE?

The Content-Security-Policy of the page does not allow WebAssembly. Add `'wasm-unsafe-eval'` to `script-src`, as the `proxy.ts` of this page does.

## Sources {#sources}

- [Sample project: examples/nextjs](https://github.com/cjmont/pqc-vault/tree/main/examples/nextjs), with the files of this page and a test in a real browser
- [Post-quantum encryption in React]({{page:react-tutorial}}): the component in detail, and the rules for using it securely
- [pqc-vault in the browser]({{page:browser-guide}}): the web entry, its loading, its errors and its limits
- Next.js, [serverExternalPackages](https://nextjs.org/docs/app/api-reference/config/next-config-js/serverExternalPackages)
- Next.js, [Content Security Policy](https://nextjs.org/docs/app/guides/content-security-policy) and [proxy.js](https://nextjs.org/docs/app/api-reference/file-conventions/proxy)
- Next.js, [Environment Variables](https://nextjs.org/docs/app/guides/environment-variables) and [Data Security](https://nextjs.org/docs/app/guides/data-security)
- React, [Server Functions](https://react.dev/reference/rsc/use-server)
- MDN, [Content-Security-Policy: script-src](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
