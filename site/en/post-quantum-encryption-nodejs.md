---
key: node-tutorial
slug: post-quantum-encryption-nodejs
headline: Post-quantum encryption in Node.js: a step-by-step tutorial
title: Post-quantum encryption in Node.js: step-by-step tutorial
description: Encrypt and sign data in Node.js with post-quantum cryptography. Install pqc-vault, create keys, seal a record with ML-KEM-768, handle errors and sign with ML-DSA-65.
tagline: From an empty project to encrypted records and signed messages, with code you can paste and run.
about: Node.js | https://en.wikipedia.org/wiki/Node.js
---

## What you will build {#goal}

A small Node.js program that encrypts a record so that only the holder of a secret key can read it, refuses a record that was moved or modified, and signs a message. The encryption is hybrid post-quantum: X25519 and ML-KEM-768 agree on the key, and AES-256-GCM encrypts the data. You need Node.js 20 or newer.

## Step 1: install {#install}

```bash
npm install pqc-vault
```

The package ships prebuilt binaries for Linux, macOS and Windows on x64 and arm64, so nothing is compiled during the install. It works with `import` and with `require`, and it includes TypeScript types. The same package also runs in a web page, as WebAssembly: see [pqc-vault in the browser]({{page:browser-guide}}).

## Step 2: create a key pair {#keys}

A key pair has a public key, which encrypts, and a secret key, which decrypts. Create it once and store the two halves in different places.

```js
import { generateKeypair, publicKeyFromSecret } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();
console.log(publicKey.length, secretKey.length); // 1222 2438

// Keys are Buffers. Store them as base64 text, for example in a secret manager.
const stored = secretKey.toString("base64");
const restored = Buffer.from(stored, "base64");

// The public key can always be recomputed from the secret key.
console.log((await publicKeyFromSecret(restored)).equals(publicKey)); // true
```

Give the public key to every service that writes data. Keep the secret key only where data is read, in a secret manager or a key management service, and never in the repository.

## Step 3: encrypt and decrypt a record {#encrypt}

`seal` encrypts to the public key and `open` decrypts with the secret key. The associated data says where the record belongs. It is not stored in the result, but the record only opens with the same value.

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

const record = Buffer.from(JSON.stringify({ name: "Ada Lovelace", iban: "ES9121000418450200051332" }));
const aad = Buffer.from("customers/842");

const sealed = await seal(record, publicKey, { aad });
console.log(sealed.length - record.length); // 1155

// Store `sealed` in a binary column, or as base64 text.
const opened = await open(sealed, secretKey, { aad });
console.log(JSON.parse(opened.toString()).name); // Ada Lovelace
```

## Step 4: handle failures {#errors}

Every failure is a `PqcVaultError` with a stable `code`. `open` reports the same code for a wrong key, a modified message and different associated data, so an attacker learns nothing from the difference.

```js
import { generateKeypair, seal, open, PqcVaultError } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();
const sealed = await seal(Buffer.from("balance 1250.00"), publicKey, { aad: Buffer.from("accounts/7") });

try {
  // The record was copied to another account.
  await open(sealed, secretKey, { aad: Buffer.from("accounts/8") });
} catch (error) {
  if (error instanceof PqcVaultError && error.code === "ERR_PQC_DECRYPTION_FAILED") {
    console.log("refused"); // refused
  } else {
    throw error;
  }
}
```

## Step 5: sign and verify {#sign}

Signatures use a separate key pair. They are hybrid as well: Ed25519 and ML-DSA-65, and both must verify.

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault";

const { publicKey, secretKey } = await generateSigningKeypair();
const message = Buffer.from(JSON.stringify({ event: "payout.approved", id: "po_3301" }));

const signature = await sign(message, secretKey, { context: Buffer.from("webhook") });

const valid = await verify(message, signature, publicKey, { context: Buffer.from("webhook") });
console.log(valid); // true
```

`verify` resolves to `false` when a signature does not verify. It does not throw, so check its result.

## What about node:crypto? {#builtin}

Recent Node.js releases include ML-DSA (from 24.6) and ML-KEM (from 24.7) in `node:crypto`, when Node.js is built with OpenSSL 3.5. That gives you the primitives. To encrypt data with them you still have to combine ML-KEM with a classical exchange, derive the key, frame the message and validate the inputs yourself.

pqc-vault does that construction for you, runs on Node.js 20 and newer, and writes the same format from Rust.

## Before production {#production}

- **Separate the keys.** Services that only write data need the public key. Only the service that reads holds the secret key.
- **Name your keys.** Store a key identifier next to each sealed record, so that keys can be rotated.
- **Bind records to their place.** Use the associated data for the tenant, the table and the row.
- **Mind the sizes.** A sealed record is 1155 bytes longer than the data, and a signature is 3379 bytes.
- **Do not log secrets.** Never write secret keys or decrypted data to logs.

## Frequently asked questions {#faq}

### Does Node.js support post-quantum cryptography?

Yes, in two ways. Recent releases include ML-KEM and ML-DSA in `node:crypto`, as primitives. Libraries such as pqc-vault give a complete encryption and signature construction on Node.js 20 and newer.

### Which Node.js versions does pqc-vault support?

Node.js 20 and newer, on Linux (glibc and musl), macOS and Windows, on x64 and arm64. Prebuilt binaries are included for these eight platforms.

### Can I use it with TypeScript and CommonJS?

Yes. The package includes type declarations and works with both `import` and `require`.

### How do I store keys and sealed data?

Keys and sealed messages are bytes. Store them in binary columns or as base64 text. Keep secret keys in a secret manager or a key management service.

### Is the data safe against quantum computers?

The key is agreed with X25519 and ML-KEM-768 together, and no quantum attack is known against ML-KEM-768. An attacker has to break both to read the data.

## Sources {#sources}

- [pqc-vault documentation]({{page:index}}): the full API, sizes and error codes
- [pqc-vault on npm](https://www.npmjs.com/package/pqc-vault)
- Node.js, [Crypto documentation](https://nodejs.org/api/crypto.html)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- NIST, [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
