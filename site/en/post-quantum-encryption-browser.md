---
key: browser-guide
slug: post-quantum-encryption-browser
headline: Post-quantum encryption in the browser with JavaScript and WebAssembly
title: Post-quantum encryption in the browser: JavaScript guide
description: Encrypt and verify in the browser with post-quantum cryptography. ML-KEM-768 and ML-DSA-65 as WebAssembly, with no setup, for React, Angular, Vue or plain JavaScript.
tagline: ML-KEM and ML-DSA in a web page: one import, no setup, and the same bytes as the server.
about: WebAssembly | https://en.wikipedia.org/wiki/WebAssembly
---

## What it is {#what}

`pqc-vault/web` is the browser entry of the pqc-vault npm package. It encrypts with X25519 and ML-KEM-768 together and signs with Ed25519 and ML-DSA-65 together, the same hybrid construction as the Node.js, Python, Java and Rust packages. It is the same Rust code, compiled to WebAssembly.

The Web Crypto API of browsers is gaining ML-KEM and ML-DSA, and not everywhere yet. In the tests of this library, Chromium 161 creates ML-KEM-768 and ML-DSA-65 keys with `crypto.subtle`, and Firefox 162 and WebKit 27.2 answer that the operation is not supported. A page that has to work in every browser brings its own implementation. This entry is that, with three properties: nothing to configure, the same API as on the server, and the same bytes, so what a page seals a server opens.

## Install and first example {#install}

```bash
npm install pqc-vault
```

Import from `pqc-vault/web`. Every function is asynchronous and works with `Uint8Array`:

```js
import { generateKeypair, open, seal } from "pqc-vault/web";

const { publicKey, secretKey } = await generateKeypair();
console.log(publicKey.length, secretKey.length); // 1222 2438

const text = new TextEncoder().encode("IBAN ES91 2100 0418 4502 0005 1332");
const aad = new TextEncoder().encode("customers/842");

const sealed = await seal(text, publicKey, { aad });
console.log(sealed.length - text.length); // 1155

const opened = await open(sealed, secretKey, { aad });
console.log(new TextDecoder().decode(opened)); // IBAN ES91 2100 0418 4502 0005 1332
```

The example creates both keys in one place to show the calls. In a real page the secret key stays on the server: see [what changes in a browser](#security). The same file runs in a browser, in a web worker and in Node.js 20 or newer.

## Two entries, one format {#entries}

| | `pqc-vault` | `pqc-vault/web` |
| --- | --- | --- |
| Runs in | Node.js 20 and newer | Browsers, web workers, Node.js |
| What it is | A native addon | WebAssembly inside the JavaScript module |
| Returns | `Buffer` | `Uint8Array` |
| Accepts | `Buffer` or `Uint8Array` | `Uint8Array` |
| Functions, options and error codes | The same | The same |
| Sealed messages, keys and signatures | The same bytes | The same bytes |

A server seals with the native entry and a page opens with the web entry, or the other way round:

```js
import { generateKeypair, seal } from "pqc-vault";
import { open } from "pqc-vault/web";

const { publicKey, secretKey } = await generateKeypair();
const sealed = await seal(Buffer.from("from the server"), publicKey);

const opened = await open(sealed, secretKey);
console.log(opened instanceof Uint8Array, Buffer.isBuffer(opened)); // true false
console.log(new TextDecoder().decode(opened)); // from the server
```

The two entries are separate names on purpose. If a bundle for the browser imports `pqc-vault`, it builds, and the functions reject with `ERR_PQC_UNSUPPORTED` and a message that names `pqc-vault/web`. They are not swapped silently because `Buffer` and `Uint8Array` behave differently, for example in `toString()`.

## Text, base64 and bytes {#bytes}

A browser has no `Buffer`. Text becomes bytes with `TextEncoder` and comes back with `TextDecoder`. To keep a key or a sealed message as text, these two functions convert to base64 and back in every browser:

```js
import { generateKeypair, publicKeyFromSecret } from "pqc-vault/web";

const toBase64 = (bytes) => btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""));
const fromBase64 = (text) => Uint8Array.from(atob(text), (char) => char.charCodeAt(0));

const { publicKey, secretKey } = await generateKeypair();
const stored = toBase64(secretKey);
console.log(stored.length); // 3252

// The public key can always be recomputed from the secret key.
const again = await publicKeyFromSecret(fromBase64(stored));
console.log(toBase64(again) === toBase64(publicKey)); // true
```

To send sealed bytes, pass them to `fetch` as the body with the content type `application/octet-stream`. To receive them, read the response with `arrayBuffer()` and wrap it in a `Uint8Array`.

## Sign and verify {#sign}

A page usually verifies: a receipt, a signed configuration, a download. The context says what the signature is for, and a signature made for one context does not verify for another.

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault/web";

const { publicKey, secretKey } = await generateSigningKeypair();
const message = new TextEncoder().encode("release 4.2.0");
const context = new TextEncoder().encode("example/releases/v1");

const signature = await sign(message, secretKey, { context });
console.log(signature.length); // 3379

console.log(await verify(message, signature, publicKey, { context })); // true
console.log(await verify(message, signature, publicKey)); // false
```

`verify` resolves to `false` when a signature does not verify. It does not throw, so read its result.

## How it loads {#loading}

There is no `init()` to call and no `.wasm` file to serve. The WebAssembly is inside the JavaScript module, compressed. The first call unpacks it with `DecompressionStream`, compiles it and runs. Later calls reuse it.

- **No bundler configuration.** It was built and run with Vite 8, Next.js 16 (Turbopack and webpack) and Angular 22 with their default settings.
- **Load it lazily.** Use `import("pqc-vault/web")` inside the function that needs it and the bundler makes a chunk of its own, 291 KB (214 KB gzipped), that the page downloads on first use.
- **Web workers.** Import it in a worker in the same way. The tests run the whole suite inside one.
- **Content-Security-Policy.** A page with a `script-src` policy needs `'wasm-unsafe-eval'` in it. That value allows WebAssembly and does not allow `eval()`.

The policy the tests use:

```text
Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none'
```

## Errors {#errors}

Every failure is a `PqcVaultError` with a stable `code` and a fixed message that never contains keys or data.

```js
import { generateKeypair, open, PqcVaultError, seal } from "pqc-vault/web";

const { publicKey, secretKey } = await generateKeypair();
const text = new TextEncoder().encode("hello");
const sealed = await seal(text, publicKey, { aad: new TextEncoder().encode("customers/842") });

try {
  await open(sealed, secretKey, { aad: new TextEncoder().encode("customers/843") });
} catch (error) {
  console.log(error instanceof PqcVaultError, error.code); // true ERR_PQC_DECRYPTION_FAILED
}

try {
  await open(new Uint8Array(2000), secretKey);
} catch (error) {
  console.log(error.code); // ERR_PQC_INVALID_CIPHERTEXT
}
```

The codes are the ones of the Node.js entry, plus one that only a browser can produce:

| Code | When |
| --- | --- |
| `ERR_PQC_INVALID_ARGUMENT` | An argument has the wrong type, for example a string where bytes are expected |
| `ERR_PQC_INVALID_KEY` | The bytes are not a key of the expected kind |
| `ERR_PQC_INVALID_CIPHERTEXT` | The bytes are not a sealed message |
| `ERR_PQC_DECRYPTION_FAILED` | Wrong key, a modified message or different associated data |
| `ERR_PQC_WASM_UNAVAILABLE` | WebAssembly could not start: the policy of the page forbids it, or the browser lacks it. A later call tries again |
| `ERR_PQC_INTERNAL` | An unexpected failure inside the library. The next call runs on a new instance |

## What changes in a browser {#security}

The cryptography is the same as on the server. The place is not. A page runs code from the network, next to other scripts, on a machine you do not control.

- **Ship public keys only.** A page encrypts to the server's public key and verifies the server's signatures. Secret keys stay on the server.
- **Everything the page holds, its scripts can read.** That includes keys in memory, in `localStorage` and in IndexedDB. If a page must decrypt, create its key there with `generateKeypair()` and accept that limit.
- **The key comes with the code.** Whoever can change the files you serve can change the public key. This protects a message from what sits between the page and the service that opens it, and not from that service or from whoever controls the page.
- **Sealing is not authentication.** Anyone can seal a message to a public key. Authenticate users as usual.
- **It does not replace HTTPS.** TLS authenticates the server that delivers the page.

Inside the library, secret keys and plain text are wiped from the WebAssembly memory when each call ends. What the JavaScript engine does with its own copies is outside its reach.

## Size and speed {#performance}

Measured with pqc-vault {{version}} on one desktop computer. The times change with the machine.

| | Measured |
| --- | --- |
| WebAssembly module | 660 KB, 206 KB gzipped |
| Library chunk in a bundle | 291 KB, 214 KB gzipped |
| First call in a new page | 15 ms in Chromium 161, 16 ms in Firefox 162, 59 ms in WebKit 27.2 |
| `seal` or `open` of 1 KiB | under half a millisecond |
| `sign` of 1 KiB, as WebAssembly under Node.js | 1.3 ms |
| `verify` of 1 KiB, as WebAssembly under Node.js | 0.4 ms |

The native entry is the one to use on a server. The web entry also runs in Node.js, which is how most of its tests run, and is meant for places where a native addon cannot be loaded.

## Frameworks {#frameworks}

Each of these tutorials builds the same form, sealed in the page and opened on the server, from a sample project with a test in a real browser:

- [React with Vite]({{page:react-tutorial}}): a form action with `useActionState`, and the rules for using it securely
- [Next.js]({{page:nextjs-tutorial}}): a Client Component that seals, a Route Handler that opens, and a policy with nonces
- [Angular]({{page:angular-tutorial}}): a service, signals and `HttpClient` with binary bodies

Nothing in the library depends on a framework. With plain JavaScript, Vue or Svelte, import it in the module that handles the form.

## Frequently asked questions {#faq}

### Can I use ML-KEM in the browser?

Yes. `pqc-vault/web` gives a web page hybrid encryption with X25519 and ML-KEM-768, as WebAssembly. Call `seal(data, publicKey)` to encrypt and `open(sealed, secretKey)` to decrypt.

### Does the Web Crypto API support post-quantum algorithms?

In some browsers. MDN lists ML-KEM in `crypto.subtle` in Chrome since version 155. In the tests of this library, Chromium 161 creates ML-KEM-768 and ML-DSA-65 keys, and Firefox 162 and WebKit 27.2 answer that the operation is not supported. A page that has to work in every browser still needs a library.

### Do I have to serve a .wasm file or call init()?

No. The WebAssembly is inside the JavaScript module and starts on the first call. There is no file to copy and no bundler plugin.

### Is WebAssembly cryptography safe against timing attacks?

It has weaker guarantees than native code. The libraries underneath are written to avoid timing that depends on secrets, but every browser compiles WebAssembly again and nothing checks the result. A page also shares the machine with other pages. It is one more reason to use the browser to encrypt and verify with public keys, where there is no secret to leak.

### Is Web Crypto with ML-KEM enough to encrypt data?

It gives the primitive. To encrypt data you still combine ML-KEM with a classical exchange, derive the key, frame the message and validate the inputs. pqc-vault is that construction, and it writes the same format in the browser and on the server.

### Can a page decrypt what a server encrypted?

Yes. The bytes are the same in every pqc-vault package: Node.js, the browser, Python, Java and Rust read each other's sealed messages and signatures.

### Which browsers does it need?

A browser with WebAssembly and `DecompressionStream`. MDN lists `DecompressionStream` in Chrome since version 80, Firefox since 113 and Safari since 16.4. The tests run in Chromium, Firefox and WebKit.

## Sources {#sources}

- [pqc-vault documentation]({{page:index}}): the full API, sizes and error codes
- [pqc-vault on npm](https://www.npmjs.com/package/pqc-vault)
- [Sample projects](https://github.com/cjmont/pqc-vault/tree/main/examples) for React, Next.js and Angular
- MDN, [WebAssembly](https://developer.mozilla.org/en-US/docs/WebAssembly)
- MDN, [Content-Security-Policy: script-src](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src)
- MDN, [DecompressionStream](https://developer.mozilla.org/en-US/docs/Web/API/DecompressionStream)
- MDN, [SubtleCrypto](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- NIST, [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
