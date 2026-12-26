# pqc-vault

![pqc-vault: hybrid post-quantum cryptography for Node.js, Python, Rust and Java](site/static/pqc-banner.jpg)

> Hybrid post-quantum encryption and signatures for Node.js, the browser, Python, Java and Rust: a small
> libsodium-style API over a formally-verified backend. Protect data **today**
> against **harvest-now, decrypt-later**.
>
> Cifrado y firmas post-cuánticas híbridas para Node.js, el navegador, Python, Java y Rust: una API pequeña,
> estilo libsodium, sobre un backend formalmente verificado. Protege datos **hoy**
> frente a **capturar ahora, descifrar después**.

[![CI](https://github.com/cjmont/pqc-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/cjmont/pqc-vault/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/pqc-vault)](https://www.npmjs.com/package/pqc-vault)
[![PyPI](https://img.shields.io/pypi/v/pqc-vault)](https://pypi.org/project/pqc-vault/)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.cjmont/pqc-vault)](https://central.sonatype.com/artifact/io.github.cjmont/pqc-vault)
[![crates.io](https://img.shields.io/crates/v/pqc-vault)](https://crates.io/crates/pqc-vault)

**X25519 + ML-KEM-768** encryption · **Ed25519 + ML-DSA-65** signatures · AES-256-GCM · 150/150 NIST ACVP test vectors

**Documentation:** [cjmont.github.io/pqc-vault](https://cjmont.github.io/pqc-vault/) · **Documentación:** [en español](https://cjmont.github.io/pqc-vault/es/)

**English** · [Español](#español)

---

## What it is

`pqc-vault` encrypts and signs with a classical algorithm and a post-quantum
algorithm at the same time. An attacker has to break **both**:

| | Classical | Post-quantum | Combined by |
| --- | --- | --- | --- |
| Encryption (`seal` / `open`) | X25519 | ML-KEM-768 | HKDF-SHA256, then AES-256-GCM |
| Signatures (`sign` / `verify`) | Ed25519 | ML-DSA-65 | both signatures must verify |

A quantum computer running Shor's algorithm breaks X25519 and Ed25519; no
quantum attack of that kind is known against ML-KEM and ML-DSA, which NIST
standardised for this purpose (security category 3 for these parameter sets).
The classical half is there in case the newer lattice schemes turn out weaker
than expected.

It does **not** implement any cryptographic primitive by hand. ML-KEM and
ML-DSA come from [libcrux](https://github.com/cryspen/libcrux), which is
formally verified; the classical primitives come from RustCrypto and dalek.
This project is the layer on top: key and message formats, the hybrid
construction, input validation, and packaging.

The same core is published four times, with the same version number:

- **npm**: [`pqc-vault`](https://www.npmjs.com/package/pqc-vault), for Node.js, and for the
  browser as WebAssembly (`pqc-vault/web`). Usage guide in [packages/pqc-vault/README.md](packages/pqc-vault/README.md).
- **PyPI**: [`pqc-vault`](https://pypi.org/project/pqc-vault/), for Python.
  Usage guide in [crates/pqc-vault-py/README.md](crates/pqc-vault-py/README.md).
- **Maven Central**: [`io.github.cjmont:pqc-vault`](https://central.sonatype.com/artifact/io.github.cjmont/pqc-vault), for Java.
  Usage guide in [packages/pqc-vault-java/README.md](packages/pqc-vault-java/README.md).
- **crates.io**: [`pqc-vault`](https://crates.io/crates/pqc-vault), for Rust.
  Usage guide in [crates/pqc-vault-core/README.md](crates/pqc-vault-core/README.md).

## Install

```bash
npm install pqc-vault      # Node.js 20 or newer
pip install pqc-vault      # Python 3.9 or newer
cargo add pqc-vault        # Rust 1.89 or newer
```

For Java 8 or newer, add the dependency from Maven Central (with Gradle:
`implementation("io.github.cjmont:pqc-vault:0.3.0")`):

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>0.3.0</version>
</dependency>
```

`npm install`, `pip install` and the Java dependency never compile anything.
Prebuilt binaries ship for:

| | x64 | arm64 |
| --- | --- | --- |
| Linux (glibc 2.17 or newer) | yes | yes |
| Linux (musl, Alpine) | yes | yes |
| macOS | yes (Intel) | yes (Apple silicon) |
| Windows | yes | yes |

ESM (`import`) and CommonJS (`require`) both work. TypeScript types are included.

In a browser the same npm package runs as WebAssembly: import `pqc-vault/web`.
No platform binary is involved and there is nothing to configure in the bundler.

## Quickstart

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

const pii = Buffer.from(JSON.stringify({ iban: "ES91...", dni: "12345678Z" }));

const sealed = await seal(pii, publicKey); // safe to store or send
const recovered = await open(sealed, secretKey); // only the secret key opens it

console.log(JSON.parse(recovered.toString()));
```

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault";

const { publicKey, secretKey } = await generateSigningKeypair();

const order = Buffer.from("transfer 1000 EUR");
const signature = await sign(order, secretKey);

await verify(order, signature, publicKey); // true
await verify(Buffer.from("transfer 9999 EUR"), signature, publicKey); // false
```

A runnable end-to-end example is in
[examples/protect-pii.mjs](examples/protect-pii.mjs).

In a web page, import `pqc-vault/web`. It has the same functions, resolves to
`Uint8Array`, and what it seals the Node.js entry opens:

```js
import { seal } from "pqc-vault/web";

// The page encrypts to the server's public key. Only the server can open it.
const sealed = await seal(new TextEncoder().encode("typed by the user"), serverPublicKey);
await fetch("/api/messages", { method: "POST", body: sealed });
```

A page needs public keys only: secret keys stay on the server. There are sample
projects, each with a test in a real browser, for [React](examples/react/),
[Next.js](examples/nextjs/) and [Angular](examples/angular/).

The same in Python, where keys, sealed messages and signatures are `bytes`:

```python
import pqc_vault

public_key, secret_key = pqc_vault.generate_keypair()
sealed = pqc_vault.seal(b"customer record", public_key)
assert pqc_vault.open(sealed, secret_key) == b"customer record"

verifying_key, signing_key = pqc_vault.generate_signing_keypair()
signature = pqc_vault.sign(b"transfer 1000 EUR", signing_key)
assert pqc_vault.verify(b"transfer 1000 EUR", signature, verifying_key)
```

And in Java, where every operation is a static method of `PqcVault` over `byte[]`:

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class Quickstart {
    public static void main(String[] args) {
        // Encryption: X25519 + ML-KEM-768, then AES-256-GCM.
        KeyPair keys = PqcVault.generateKeypair();
        byte[] record = "customer record".getBytes(StandardCharsets.UTF_8);
        byte[] sealed = PqcVault.seal(record, keys.publicKey());
        System.out.println(Arrays.equals(PqcVault.open(sealed, keys.secretKey()), record)); // true

        // Signatures: Ed25519 + ML-DSA-65.
        KeyPair signing = PqcVault.generateSigningKeypair();
        byte[] order = "transfer 1000 EUR".getBytes(StandardCharsets.UTF_8);
        byte[] signature = PqcVault.sign(order, signing.secretKey());
        System.out.println(PqcVault.verify(order, signature, signing.publicKey())); // true
    }
}
```

## API (Node.js)

Every function takes `Uint8Array` or `Buffer`, returns a promise, and never
throws synchronously.

```ts
// Encryption
generateKeypair(): Promise<{ publicKey: Buffer; secretKey: Buffer }>;
seal(data, recipientPublicKey, options?: { aad?: Uint8Array; suite?: 1 | 2 }): Promise<Buffer>;
open(sealed, recipientSecretKey, options?: { aad?: Uint8Array }): Promise<Buffer>;

// Signatures
generateSigningKeypair(options?: { algorithm?: "hybrid" | "ml-dsa-65" }): Promise<{ publicKey: Buffer; secretKey: Buffer }>;
sign(message, secretKey, options?: { context?: Uint8Array }): Promise<Buffer>;
verify(message, signature, publicKey, options?: { context?: Uint8Array }): Promise<boolean>;

// Keys
publicKeyFromSecret(secretKey): Promise<Buffer>;
```

The Rust API has the same operations as plain functions over byte slices; see
the [crate guide](crates/pqc-vault-core/README.md).

### Associated data (`aad`)

Bytes that are authenticated with the message but not stored in it. `open`
needs the same bytes. Use them to tie a sealed blob to where it belongs, so a
blob copied to another record does not open there:

```js
const aad = Buffer.from(`customer:${id}/profile`);
const sealed = await seal(data, publicKey, { aad });
await open(sealed, secretKey, { aad }); // ok
await open(sealed, secretKey, { aad: Buffer.from("customer:other/profile") }); // rejects
```

### Signature context (`context`)

Up to 255 bytes that say what a signature is for. A signature only verifies
under the context it was made with, so a signed login challenge cannot be
replayed as a payment order:

```js
const signature = await sign(message, secretKey, { context: Buffer.from("payment-order") });
await verify(message, signature, publicKey, { context: Buffer.from("payment-order") }); // true
await verify(message, signature, publicKey, { context: Buffer.from("login") }); // false
```

### Errors

Every rejection is a `PqcVaultError` with a stable `code`:

| `code` | Meaning |
| --- | --- |
| `ERR_PQC_INVALID_ARGUMENT` | An argument has the wrong type or value, or the options object has a name the function does not know. |
| `ERR_PQC_INVALID_KEY` | Not a key of the expected kind, or key material that fails validation. |
| `ERR_PQC_INVALID_CIPHERTEXT` | Not a sealed message (bad magic, version, suite or length). |
| `ERR_PQC_DECRYPTION_FAILED` | Wrong key, modified message, or different associated data. The cause is deliberately not told apart. |
| `ERR_PQC_MESSAGE_TOO_LARGE` | More than one sealed message can carry. |
| `ERR_PQC_CONTEXT_TOO_LONG` | A signature context above 255 bytes. |
| `ERR_PQC_UNSUPPORTED` | The operation is not available for this kind of key. |
| `ERR_PQC_RANDOMNESS_UNAVAILABLE` | The system random generator failed. |
| `ERR_PQC_INTERNAL` | An unexpected failure inside the library. |

`verify` resolves to `false` for a signature that does not verify; it only
rejects for a malformed public key or a wrong argument. Always check its result.

## Upgrading from 0.1.x

0.2.0 reads everything 0.1.x wrote: stored ciphertexts, keys and signatures
keep working. What 0.2.0 **writes** by default is new, and 0.1.x cannot read it.

| | 0.1.x | 0.2.0 default | To keep writing the old format |
| --- | --- | --- | --- |
| Sealed message | suite 1 | suite 2 | `seal(data, key, { suite: 1 })` |
| Signing key | ML-DSA-65 | Ed25519 + ML-DSA-65 | `generateSigningKeypair({ algorithm: "ml-dsa-65" })` |

If 0.1.x and 0.2.0 run side by side, upgrade every reader and verifier first,
then let the writers use the defaults. Encryption keys do not change. Errors
changed shape in Node (see above). The full list is in
[CHANGELOG.md](CHANGELOG.md).

## How it works

### Encryption

```
seal(data, recipient_public_key, aad):
  0. check the recipient key: ML-KEM key check, canonical X25519 encoding
  1. ephemeral X25519   ->  ss_x = DH(ephemeral_sk, recipient_x25519_pk)
                            refused if the result is all-zero (low-order key)
  2. ML-KEM-768 encaps  ->  (kem_ct, ss_pq) = Encaps(recipient_mlkem_pk)
  3. key = HKDF-SHA256(salt = "pqc-vault/v2/salt",
                       ikm  = ss_pq ‖ ss_x,
                       info = "pqc-vault/v2/seal" ‖ suite ‖ kem_ct ‖ ephemeral_pk
                              ‖ SHA-256(recipient public key))
  4. body ‖ tag = AES-256-GCM(key, nonce, data, aad = header ‖ aad)
```

The output is a versioned, self-describing message, 1155 bytes longer than the
data:

```
"PQCV" (4) | version (1) | suite (1) | flags (1)
           | ML-KEM ciphertext (1088) | ephemeral X25519 key (32)
           | nonce (12) | body (N) | GCM tag (16)
```

- Both shared secrets feed the key derivation: breaking only X25519 or only
  ML-KEM does not give the AES key.
- The whole header is authenticated, so changing the version, the suite, the
  KEM ciphertext, the ephemeral key or the nonce makes `open` fail.
- The key derivation includes the recipient public key, so a message opens only
  under the key it was sealed to.
- `seal` is anonymous: it does not say who sealed the message. To prove the
  origin, sign as well.

### Signatures

```
sign(message, secret_key, context):
  m' = "pqc-vault/v2/hybrid-sign" ‖ len(context) ‖ context
       ‖ SHA-256(signer public key) ‖ SHA-512(message)
  signature = Ed25519.sign(m') ‖ ML-DSA-65.sign(m')

verify: the Ed25519 half AND the ML-DSA-65 half must both verify
```

Neither half signs the message directly, so neither half is a valid signature
outside this scheme, and a signature is bound to its context and to the exact
public key.

### Sizes (bytes)

| | Public key | Secret key | Output |
| --- | --- | --- | --- |
| Encryption | 1222 | 2438 | data + 1155 |
| Hybrid signature | 1990 | 70 | 3379 |
| ML-DSA-65 signature (0.1.x keys) | 1958 | 4038 | 3315 |

## What is checked

- **NIST ACVP vectors.** The pinned libcrux backend is run against the official
  [ACVP test vectors](https://github.com/usnistgov/ACVP-Server) for ML-KEM-768
  and ML-DSA-65 (key generation, encapsulation, decapsulation, key checks,
  signing, verification): **150 of 150** pass, on every CI run. The vendored
  vectors are pinned by SHA-256.
- **Project Wycheproof vectors.** The backend is also run against the
  [Wycheproof](https://github.com/C2SP/wycheproof) vectors for X25519, Ed25519,
  AES-256-GCM, HKDF-SHA256, ML-KEM-768 and ML-DSA-65, the inputs that have
  broken real implementations (low-order and non-canonical points, malleable
  signatures, unreduced keys, signatures at the edge of every bound):
  **1653 of 1653** pass. Seventeen more ML-DSA vectors need an interface the
  backend does not expose and are not run. The ML-KEM keys Wycheproof marks
  invalid and the X25519 points it flags as low-order or non-canonical are
  also given to the library itself, which must refuse them.
- **Formally-verified primitives.** ML-KEM and ML-DSA come from libcrux, which
  is verified with hax/F\*.
- **Published vectors for the classical half.** X25519 (RFC 7748), HKDF-SHA256
  (RFC 5869), Ed25519 (RFC 8032) and AES-256-GCM.
- **An independent re-implementation** of both encryption suites and of the
  hybrid signature lives in the test suite; each side must accept what the
  other produces.
- **Tampering.** Every single-bit change of a sealed message is tried and must
  fail; so are truncated, extended and randomly corrupted inputs, every
  low-order X25519 point, and keys of the wrong kind.
- **Fuzzing.** Three cargo-fuzz targets give arbitrary bytes and damaged
  copies of valid blobs to everything that parses an input ([fuzz/](fuzz/)).
  They are run before a release, not on every commit. The session for 0.2.0,
  about 340,000 executions, found no panic, no hang and nothing forged that
  opened or verified.
- **Compatibility.** Fixtures written by 0.1.4 and by 0.2.0 are read on every
  run.
- **Every platform.** Each of the eight prebuilt binaries is built and then
  tested on its own operating system and architecture before it can be
  published (the Intel macOS binary runs under Rosetta); the core tests also
  run on x86-64 and arm64. Before publishing, the packed npm tarballs are
  installed into an empty project and used.
- **Browsers.** The WebAssembly build runs the same suite under Node.js and
  inside Chromium, Firefox and WebKit: in a page with the recommended
  Content-Security-Policy, in a page whose policy forbids WebAssembly, and in
  a web worker. Each browser exchanges messages and signatures with the native
  build in both directions. The React, Next.js and Angular samples are built
  and driven in a browser on every run.
- **Signed releases.** npm packages carry **provenance** (verify with
  `npm audit signatures`); prebuilt binaries are signed with **cosign**
  (keyless) and attached to each GitHub release.
- **No oracle.** `open` reports one generic failure for a wrong key, a modified
  message or different associated data.
- **System entropy.** All randomness comes from the operating system through
  `getrandom`. In a browser that is `crypto.getRandomValues`.

## What it does not do

- It does not store or rotate keys. The secret key is yours to protect (an
  HSM, a KMS, a secrets manager); never keep it next to the ciphertext.
- `seal` has no forward secrecy on the recipient side: whoever obtains the
  secret key later can open every message sealed to it.
- Messages are sealed in memory, in one piece. There is no streaming mode.

## Guides

<!-- guides:en:start -->
<!-- Generated by scripts/build-docs.mjs from site/. -->

- [Is AES-256 quantum-safe? Symmetric encryption, hashes and Grover's algorithm](https://cjmont.github.io/pqc-vault/is-aes-256-quantum-safe/): What a quantum computer does to AES and to hash functions, and where the real weakness of an AES-encrypted system is.
- [Post-quantum encryption in Angular: a service that encrypts in the browser](https://cjmont.github.io/pqc-vault/post-quantum-encryption-angular/): An Angular service that encrypts what the user types before it leaves the page, with signals, HttpClient and a lazy chunk.
- [Post-quantum encryption in the browser with JavaScript and WebAssembly](https://cjmont.github.io/pqc-vault/post-quantum-encryption-browser/): ML-KEM and ML-DSA in a web page: one import, no setup, and the same bytes as the server.
- [Harvest now, decrypt later: the quantum threat to data you send today](https://cjmont.github.io/pqc-vault/harvest-now-decrypt-later/): Why encrypted data recorded today can be read years from now, which data that matters for, and what stops it.
- [Hybrid post-quantum encryption: why X25519 and ML-KEM are used together](https://cjmont.github.io/pqc-vault/hybrid-post-quantum-encryption/): One classical key exchange and one post-quantum, combined so that an attacker has to break both.
- [How to encrypt a file in Java with post-quantum cryptography](https://cjmont.github.io/pqc-vault/encrypt-file-java/): From a file on disk to an encrypted copy that only the holder of the secret key can open.
- [Post-quantum cryptography in Java: ML-KEM and ML-DSA in the JDK](https://cjmont.github.io/pqc-vault/post-quantum-cryptography-java/): Which JDK you need, two examples that run, and what the JDK leaves to you when you encrypt data.
- [Key rotation in Java: key identifiers and re-encryption](https://cjmont.github.io/pqc-vault/key-rotation-java/): How to change an encryption key while the service keeps running, with a complete Java example.
- [ML-DSA in Java: how to sign and verify with ML-DSA-65](https://cjmont.github.io/pqc-vault/ml-dsa-java/): Post-quantum digital signatures in Java, from the first signature to a webhook you can verify.
- [ML-KEM in Java: how to encrypt data with ML-KEM-768](https://cjmont.github.io/pqc-vault/ml-kem-java/): What ML-KEM gives you, what it does not, and a complete Java example that encrypts with ML-KEM-768.
- [Post-quantum encryption on Java 8, 11, 17 and 21](https://cjmont.github.io/pqc-vault/post-quantum-encryption-java-8-11-17/): Which Java versions have ML-KEM and ML-DSA, how to check the one you run, and how to encrypt on any of them.
- [Post-quantum encryption in Spring Boot: encrypt database columns](https://cjmont.github.io/pqc-vault/post-quantum-encryption-spring-boot/): A Spring Boot service that stores personal data encrypted with post-quantum cryptography, file by file.
- [Post-quantum encryption in Java: a step-by-step tutorial](https://cjmont.github.io/pqc-vault/post-quantum-encryption-java/): From the Maven dependency to encrypted records and signed messages, with code you can paste and run.
- [Migrating to post-quantum cryptography: deadlines and a practical checklist](https://cjmont.github.io/pqc-vault/post-quantum-migration/): The dates that apply, what to change first, and the steps a software team can start on this quarter.
- [Post-quantum digital signatures: ML-DSA explained](https://cjmont.github.io/pqc-vault/post-quantum-signatures-ml-dsa/): The post-quantum replacement for RSA and elliptic-curve signatures: the options, the sizes, when to switch and how to sign.
- [ML-KEM explained: what it is, how it works and how it differs from Kyber](https://cjmont.github.io/pqc-vault/ml-kem-vs-kyber/): The post-quantum standard for agreeing on keys: how it works, how big it is, and what changed from Kyber.
- [Post-quantum encryption in Next.js: seal in the browser, open in a Route Handler](https://cjmont.github.io/pqc-vault/post-quantum-encryption-nextjs/): Which part of a Next.js application encrypts, which part decrypts, and the three settings that make it build.
- [NIST post-quantum standards: FIPS 203, FIPS 204 and FIPS 205 explained](https://cjmont.github.io/pqc-vault/nist-post-quantum-standards/): What each standard is for, how big its keys are, what the security categories mean and which deadlines apply.
- [Post-quantum encryption in Node.js: a step-by-step tutorial](https://cjmont.github.io/pqc-vault/post-quantum-encryption-nodejs/): From an empty project to encrypted records and signed messages, with code you can paste and run.
- [Post-quantum encryption: what it is and how to start using it](https://cjmont.github.io/pqc-vault/post-quantum-encryption/): Encryption that still holds when the attacker has a quantum computer. What it is, which algorithms are standard, and how to use it today.
- [Post-quantum encryption in Python: a step-by-step tutorial](https://cjmont.github.io/pqc-vault/post-quantum-encryption-python/): From pip install to encrypted records and signed messages, with code you can paste and run.
- [Quantum computing and encryption: what a quantum computer can and cannot break](https://cjmont.github.io/pqc-vault/quantum-computing-and-encryption/): Which encryption a quantum computer breaks, which it does not, how far away that is, and what to change today.
- [Quantum encryption vs post-quantum encryption: the difference, and which one you need](https://cjmont.github.io/pqc-vault/quantum-encryption-vs-post-quantum-encryption/): Two things with similar names. One needs special hardware, the other is a software update.
- [Post-quantum encryption in React: encrypt a form in the browser, securely](https://cjmont.github.io/pqc-vault/post-quantum-encryption-react/): How a React component encrypts what the user types before it leaves the page, and the rules that keep it secure.
- [Post-quantum encryption in Rust: a step-by-step tutorial](https://cjmont.github.io/pqc-vault/post-quantum-encryption-rust/): From cargo add to encrypted records and signed messages, with programs you can compile and run.
- [Shor's algorithm: how a quantum computer breaks RSA and elliptic curves](https://cjmont.github.io/pqc-vault/shors-algorithm/): The quantum algorithm behind the threat to today's encryption: what it does, how big a machine it needs and what it cannot break.

<!-- guides:en:end -->

## FAQ

<!-- faq:en:start -->
<!-- Generated by scripts/build-docs.mjs from site/. -->

### What is pqc-vault?

pqc-vault is an open-source library (Apache-2.0) for Node.js, the browser, Python, Java and Rust that encrypts and signs data with a classical algorithm and a post-quantum algorithm at the same time. Encryption combines X25519 with ML-KEM-768 and AES-256-GCM. Signatures combine Ed25519 with ML-DSA-65. An attacker has to break both algorithms of a pair.

### What is hybrid post-quantum encryption?

Hybrid post-quantum encryption derives one encryption key from two key exchanges: a classical one (X25519 in pqc-vault) and a post-quantum one (ML-KEM-768). The data stays confidential as long as either of the two is unbroken. It protects against a future quantum computer without giving up algorithms that have been studied for decades.

### What does "harvest now, decrypt later" mean?

It is an attack in which encrypted data is recorded today and kept until a quantum computer can break the key exchange that protected it. Data that has to stay secret for years, such as personal data, financial records and identity documents, is exposed to it now. Encrypting with a post-quantum key exchange such as ML-KEM removes that exposure for everything sealed from then on.

### Is pqc-vault quantum-safe?

No quantum attack is known against ML-KEM-768 and ML-DSA-65, the post-quantum algorithms pqc-vault uses. NIST standardised them in FIPS 203 and FIPS 204 and rates these parameter sets at security category 3. No algorithm is proven unbreakable, which is why pqc-vault keeps a classical algorithm in each pair. The library is not a FIPS 140-3 validated module and has not had an independent third-party security audit.

### How do I encrypt data with ML-KEM in Node.js?

Install pqc-vault with `npm install pqc-vault`, create a key pair with `generateKeypair()` and call `seal(data, publicKey)`. To decrypt, call `open(sealed, secretKey)`. `seal` runs an X25519 exchange and an ML-KEM-768 encapsulation, derives an AES-256-GCM key from both with HKDF-SHA256 and encrypts the data. The result is 1155 bytes longer than the input.

### How do I sign data with ML-DSA in Node.js?

Create a key pair with `generateSigningKeypair()`, sign with `sign(message, secretKey)` and check with `verify(message, signature, publicKey)`, which resolves to `true` or `false`. The signature is hybrid: an Ed25519 signature and an ML-DSA-65 signature, 3379 bytes in total, and both must verify.

### How do I encrypt in the browser, in React or in Angular?

Import `pqc-vault/web` from the same npm package. It runs as WebAssembly with the same functions: `seal(data, publicKey)` encrypts in the page to the server's public key, and the server opens with `open(sealed, secretKey)`. There is nothing to configure in the bundler. Keep secret keys on the server and give the page public keys only.

### How do I encrypt data with ML-KEM in Python?

Install pqc-vault with `pip install pqc-vault`, create a key pair with `pqc_vault.generate_keypair()` and call `pqc_vault.seal(data, public_key)`. To decrypt, call `pqc_vault.open(sealed, secret_key)`. The functions take and return `bytes`, and the sealed message is the same one the Node.js package and the Rust crate read. Python 3.9 or newer is needed.

### How do I encrypt data with ML-KEM in Java?

Add the dependency `io.github.cjmont:pqc-vault` from Maven Central, create a key pair with `PqcVault.generateKeypair()` and call `PqcVault.seal(data, keys.publicKey())`. To decrypt, call `PqcVault.open(sealed, keys.secretKey())`. The methods take and return `byte[]`, and the sealed message is the same one the Node.js, Python and Rust packages read. Java 8 or newer is needed.

### Which algorithms does pqc-vault use?

X25519 (RFC 7748) and ML-KEM-768 (FIPS 203) for key exchange, HKDF-SHA256 (RFC 5869) for key derivation, AES-256-GCM for encryption, and Ed25519 (RFC 8032) with ML-DSA-65 (FIPS 204) for signatures. ML-KEM is the standard that came from Kyber, and ML-DSA the one that came from Dilithium.

### How large are the keys, ciphertexts and signatures?

An encryption public key is 1222 bytes and its secret key 2438 bytes. A sealed message is 1155 bytes longer than the data. A hybrid signing public key is 1990 bytes, its secret key 70 bytes, and a signature 3379 bytes.

### Which platforms does pqc-vault support?

Node.js 20 or newer on Linux (glibc 2.17 or newer, and musl such as Alpine), macOS (Intel and Apple silicon) and Windows, on x64 and arm64. The npm package ships prebuilt binaries for these eight platforms, so nothing is compiled on install. It works with ESM and CommonJS and includes TypeScript types. In a browser the same npm package runs as WebAssembly, through `pqc-vault/web`. The Python package needs CPython 3.9 or newer and ships wheels for the same eight platforms. The Java package needs Java 8 or newer and carries the native library for the same eight platforms inside one JAR. The Rust crate needs Rust 1.89 or newer.

### Does pqc-vault implement the cryptography itself?

No. ML-KEM and ML-DSA come from libcrux, which is formally verified, and the classical primitives come from the RustCrypto and dalek projects. pqc-vault is the layer on top: the key and message formats, the hybrid construction, input validation and packaging.

### How is pqc-vault tested?

The backend passes 150 of 150 NIST ACVP vectors and 1653 of 1653 Project Wycheproof vectors. The test suite contains an independent re-implementation of the hybrid constructions, tries every single-bit change of a sealed message, and includes fuzz targets. Each of the eight prebuilt binaries is tested on its own platform before it is published.

### Can pqc-vault 0.2 read data written by 0.1?

Yes. Version 0.2.0 opens every message, key and signature written by 0.1.x. What 0.2.0 writes by default is a newer format that 0.1.x cannot read, so upgrade every reader first. `seal(data, key, { suite: 1 })` keeps writing the old format meanwhile. Version 0.3.0 writes the same bytes as 0.2.0.

### Does pqc-vault manage or store keys?

No. It creates keys and uses them, and leaves storage and rotation to you. Keep the secret key in an HSM, a KMS or a secrets manager, never next to the data it protects.

<!-- faq:en:end -->

## Repository

```
crates/pqc-vault-core   the cryptography, in Rust (published as the `pqc-vault` crate)
crates/pqc-vault-napi   the Node.js binding (napi-rs)
crates/pqc-vault-py     the Python package (PyO3, maturin)
crates/pqc-vault-jni    the Java binding (JNI)
crates/pqc-vault-wasm   the browser binding (wasm-bindgen)
packages/pqc-vault      the npm package: TypeScript API, ESM + CommonJS, Node.js and browser entries
packages/pqc-vault-java the Java package (Maven): API, loader of the native library
examples/               a runnable example, and the sample projects of the tutorials
                        (React, Next.js, Angular, Spring Boot)
scripts/                vector vendoring, version check, post-release check
```

```bash
cargo test -p pqc-vault                            # core tests and NIST vectors
npm --prefix packages/pqc-vault ci
npm --prefix packages/pqc-vault run build          # native addon + WebAssembly + TypeScript
npm --prefix packages/pqc-vault test
```

Changes are listed in [CHANGELOG.md](CHANGELOG.md). To report a vulnerability,
see [SECURITY.md](SECURITY.md).

## Related

- [`pqc-vault-tfm`](https://www.npmjs.com/package/pqc-vault-tfm): the author's
  academic reference implementation (from scratch, educational). `pqc-vault` is
  the production package and delegates to verified backends instead.

## License

[Apache-2.0](LICENSE)

---

# Español

[English](#pqc-vault) · **Español**

## Qué es

`pqc-vault` cifra y firma con un algoritmo clásico y uno post-cuántico a la
vez. Un atacante tiene que romper **los dos**:

| | Clásico | Post-cuántico | Cómo se combinan |
| --- | --- | --- | --- |
| Cifrado (`seal` / `open`) | X25519 | ML-KEM-768 | HKDF-SHA256 y después AES-256-GCM |
| Firmas (`sign` / `verify`) | Ed25519 | ML-DSA-65 | las dos firmas deben verificar |

Un ordenador cuántico con el algoritmo de Shor rompe X25519 y Ed25519; contra
ML-KEM y ML-DSA no se conoce ningún ataque cuántico de ese tipo, y el NIST los
estandarizó con ese fin (categoría de seguridad 3 para estos parámetros). La
mitad clásica está por si los esquemas de retículos, más recientes, resultan
más débiles de lo esperado.

**No** implementa ninguna primitiva criptográfica a mano. ML-KEM y ML-DSA
vienen de [libcrux](https://github.com/cryspen/libcrux), que está formalmente
verificado; las primitivas clásicas vienen de RustCrypto y dalek. Este proyecto
es la capa de encima: formatos de claves y mensajes, la construcción híbrida,
la validación de entradas y el empaquetado.

El mismo núcleo se publica cuatro veces, con el mismo número de versión:

- **npm**: [`pqc-vault`](https://www.npmjs.com/package/pqc-vault), para Node.js, y para el
  navegador como WebAssembly (`pqc-vault/web`). Guía de uso en [packages/pqc-vault/README.md](packages/pqc-vault/README.md).
- **PyPI**: [`pqc-vault`](https://pypi.org/project/pqc-vault/), para Python.
  Guía de uso en [crates/pqc-vault-py/README.md](crates/pqc-vault-py/README.md).
- **Maven Central**: [`io.github.cjmont:pqc-vault`](https://central.sonatype.com/artifact/io.github.cjmont/pqc-vault), para Java.
  Guía de uso en [packages/pqc-vault-java/README.md](packages/pqc-vault-java/README.md).
- **crates.io**: [`pqc-vault`](https://crates.io/crates/pqc-vault), para Rust.
  Guía de uso en [crates/pqc-vault-core/README.md](crates/pqc-vault-core/README.md).

## Instalación

```bash
npm install pqc-vault      # Node.js 20 o superior
pip install pqc-vault      # Python 3.9 o superior
cargo add pqc-vault        # Rust 1.89 o superior
```

Para Java 8 o superior, añade la dependencia desde Maven Central (con Gradle:
`implementation("io.github.cjmont:pqc-vault:0.3.0")`):

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>0.3.0</version>
</dependency>
```

`npm install`, `pip install` y la dependencia de Java no compilan nada. Hay
binarios ya compilados para:

| | x64 | arm64 |
| --- | --- | --- |
| Linux (glibc 2.17 o superior) | sí | sí |
| Linux (musl, Alpine) | sí | sí |
| macOS | sí (Intel) | sí (Apple silicon) |
| Windows | sí | sí |

Funciona con ESM (`import`) y con CommonJS (`require`). Incluye los tipos de
TypeScript.

En un navegador, el mismo paquete de npm se ejecuta como WebAssembly: importa
`pqc-vault/web`. No interviene ningún binario de plataforma y no hay nada que
configurar en el empaquetador.

## Inicio rápido

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

const datos = Buffer.from(JSON.stringify({ iban: "ES91...", dni: "12345678Z" }));

const cifrado = await seal(datos, publicKey); // se puede guardar o enviar
const recuperado = await open(cifrado, secretKey); // solo la clave secreta lo abre

console.log(JSON.parse(recuperado.toString()));
```

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault";

const { publicKey, secretKey } = await generateSigningKeypair();

const orden = Buffer.from("transferir 1000 EUR");
const firma = await sign(orden, secretKey);

await verify(orden, firma, publicKey); // true
await verify(Buffer.from("transferir 9999 EUR"), firma, publicKey); // false
```

Hay un ejemplo completo y ejecutable en
[examples/protect-pii.mjs](examples/protect-pii.mjs).

En una página web, importa `pqc-vault/web`. Tiene las mismas funciones,
devuelve `Uint8Array`, y lo que sella lo abre la entrada de Node.js:

```js
import { seal } from "pqc-vault/web";

// La página cifra hacia la clave pública del servidor. Solo el servidor puede abrirlo.
const cifrado = await seal(new TextEncoder().encode("escrito por el usuario"), clavePublicaDelServidor);
await fetch("/api/messages", { method: "POST", body: cifrado });
```

Una página solo necesita claves públicas: las claves secretas se quedan en el
servidor. Hay proyectos de ejemplo, cada uno con una prueba en un navegador
real, para [React](examples/react/), [Next.js](examples/nextjs/) y
[Angular](examples/angular/).

Lo mismo en Python, donde las claves, los mensajes cifrados y las firmas son `bytes`:

```python
import pqc_vault

public_key, secret_key = pqc_vault.generate_keypair()
sealed = pqc_vault.seal(b"registro de cliente", public_key)
assert pqc_vault.open(sealed, secret_key) == b"registro de cliente"

verifying_key, signing_key = pqc_vault.generate_signing_keypair()
signature = pqc_vault.sign(b"transferir 1000 EUR", signing_key)
assert pqc_vault.verify(b"transferir 1000 EUR", signature, verifying_key)
```

Y en Java, donde cada operación es un método estático de `PqcVault` sobre `byte[]`:

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class Quickstart {
    public static void main(String[] args) {
        // Cifrado: X25519 + ML-KEM-768, y después AES-256-GCM.
        KeyPair keys = PqcVault.generateKeypair();
        byte[] record = "registro de cliente".getBytes(StandardCharsets.UTF_8);
        byte[] sealed = PqcVault.seal(record, keys.publicKey());
        System.out.println(Arrays.equals(PqcVault.open(sealed, keys.secretKey()), record)); // true

        // Firmas: Ed25519 + ML-DSA-65.
        KeyPair signing = PqcVault.generateSigningKeypair();
        byte[] order = "transferir 1000 EUR".getBytes(StandardCharsets.UTF_8);
        byte[] signature = PqcVault.sign(order, signing.secretKey());
        System.out.println(PqcVault.verify(order, signature, signing.publicKey())); // true
    }
}
```

## API (Node.js)

Todas las funciones aceptan `Uint8Array` o `Buffer`, devuelven una promesa y
nunca lanzan de forma síncrona. Las firmas de las funciones están en la
[sección en inglés](#api-nodejs). La API de Rust ofrece las mismas operaciones
como funciones sobre bytes; está en la
[guía del crate](crates/pqc-vault-core/README.md).

### Datos asociados (`aad`)

Bytes que se autentican junto con el mensaje pero no se guardan en él. `open`
necesita los mismos bytes. Sirven para atar un dato cifrado al sitio al que
pertenece: si alguien lo copia a otro registro, allí no se abre.

```js
const aad = Buffer.from(`cliente:${id}/perfil`);
const cifrado = await seal(datos, publicKey, { aad });
await open(cifrado, secretKey, { aad }); // correcto
await open(cifrado, secretKey, { aad: Buffer.from("cliente:otro/perfil") }); // rechaza
```

### Contexto de la firma (`context`)

Hasta 255 bytes que dicen para qué es una firma. Una firma solo verifica con el
contexto con el que se hizo, así que un reto de inicio de sesión firmado no se
puede reutilizar como orden de pago.

```js
const firma = await sign(mensaje, secretKey, { context: Buffer.from("orden-de-pago") });
await verify(mensaje, firma, publicKey, { context: Buffer.from("orden-de-pago") }); // true
await verify(mensaje, firma, publicKey, { context: Buffer.from("login") }); // false
```

### Errores

Todo rechazo es un `PqcVaultError` con un `code` estable:

| `code` | Significado |
| --- | --- |
| `ERR_PQC_INVALID_ARGUMENT` | Un argumento tiene un tipo o un valor incorrecto, o el objeto de opciones trae un nombre que la función no conoce. |
| `ERR_PQC_INVALID_KEY` | No es una clave del tipo esperado, o no supera la validación. |
| `ERR_PQC_INVALID_CIPHERTEXT` | No es un mensaje cifrado (cabecera, versión, suite o longitud incorrectas). |
| `ERR_PQC_DECRYPTION_FAILED` | Clave equivocada, mensaje modificado o datos asociados distintos. A propósito no se distingue la causa. |
| `ERR_PQC_MESSAGE_TOO_LARGE` | Más de lo que cabe en un mensaje cifrado. |
| `ERR_PQC_CONTEXT_TOO_LONG` | Un contexto de firma de más de 255 bytes. |
| `ERR_PQC_UNSUPPORTED` | La operación no existe para ese tipo de clave. |
| `ERR_PQC_RANDOMNESS_UNAVAILABLE` | Falló el generador aleatorio del sistema. |
| `ERR_PQC_INTERNAL` | Un fallo inesperado dentro de la librería. |

`verify` devuelve `false` si la firma no verifica; solo rechaza si la clave
pública está mal formada o un argumento es incorrecto. Comprueba siempre su
resultado.

## Actualizar desde 0.1.x

0.2.0 lee todo lo que escribió 0.1.x: los cifrados, las claves y las firmas
guardadas siguen funcionando. Lo que 0.2.0 **escribe** por defecto es nuevo, y
0.1.x no lo puede leer.

| | 0.1.x | 0.2.0 por defecto | Para seguir escribiendo el formato antiguo |
| --- | --- | --- | --- |
| Mensaje cifrado | suite 1 | suite 2 | `seal(datos, clave, { suite: 1 })` |
| Clave de firma | ML-DSA-65 | Ed25519 + ML-DSA-65 | `generateSigningKeypair({ algorithm: "ml-dsa-65" })` |

Si 0.1.x y 0.2.0 conviven, actualiza primero todos los lectores y
verificadores, y después deja que los escritores usen los valores por defecto.
Las claves de cifrado no cambian. En Node los errores cambian de forma (ver
arriba). La lista completa está en [CHANGELOG.md](CHANGELOG.md).

## Cómo funciona

El esquema detallado, el formato de los mensajes y los tamaños están en la
[sección en inglés](#how-it-works). En resumen:

- **Cifrado.** Se hace un intercambio X25519 efímero y un encapsulado
  ML-KEM-768 contra la clave del destinatario. Los dos secretos compartidos
  entran en HKDF-SHA256 junto con el mensaje KEM, la clave efímera y un hash de
  la clave pública del destinatario; la clave resultante cifra con AES-256-GCM.
  Romper solo X25519 o solo ML-KEM no da la clave.
- **Integridad.** Toda la cabecera y los datos asociados están autenticados:
  cualquier cambio hace fallar `open`.
- **Firmas.** Ed25519 y ML-DSA-65 firman el mismo resumen, que incluye el
  contexto, la clave pública del firmante y el hash del mensaje. La firma es
  válida solo si las dos mitades verifican.
- `seal` es anónimo: no dice quién cifró. Para probar el origen, firma además.

## Qué se comprueba

- **Vectores ACVP del NIST.** El backend libcrux fijado se ejecuta contra los
  [vectores oficiales](https://github.com/usnistgov/ACVP-Server) de ML-KEM-768
  y ML-DSA-65: pasan **150 de 150**, en cada ejecución de CI.
- **Vectores de Project Wycheproof.** El backend se ejecuta también contra los
  vectores de [Wycheproof](https://github.com/C2SP/wycheproof) para X25519,
  Ed25519, AES-256-GCM, HKDF-SHA256, ML-KEM-768 y ML-DSA-65, las entradas que
  han roto implementaciones reales (puntos de orden bajo y no canónicos,
  firmas maleables, claves no reducidas, firmas en el límite de cada cota):
  pasan **1653 de 1653**. Otros diecisiete vectores de ML-DSA necesitan una
  interfaz que el backend no expone y no se ejecutan. Las claves ML-KEM que
  Wycheproof marca como inválidas y los puntos X25519 que señala como de
  orden bajo o no canónicos se entregan además a la propia librería, que
  debe rechazarlos.
- **Primitivas formalmente verificadas.** ML-KEM y ML-DSA vienen de libcrux,
  verificado con hax/F\*.
- **Vectores publicados para la mitad clásica.** X25519 (RFC 7748), HKDF-SHA256
  (RFC 5869), Ed25519 (RFC 8032) y AES-256-GCM.
- **Una reimplementación independiente** de las dos suites de cifrado y de la
  firma híbrida dentro de las pruebas; cada lado debe aceptar lo que produce el
  otro.
- **Manipulación.** Se prueba cada cambio de un solo bit de un mensaje cifrado,
  y debe fallar; también entradas truncadas, alargadas o corrompidas al azar,
  todos los puntos X25519 de orden bajo y claves del tipo equivocado.
- **Fuzzing.** Tres objetivos de cargo-fuzz entregan bytes arbitrarios y
  copias dañadas de blobs válidos a todo lo que interpreta una entrada
  ([fuzz/](fuzz/)). Se ejecutan antes de una versión, no en cada commit. La
  sesión de 0.2.0, unas 340.000 ejecuciones, no encontró ningún pánico, ningún
  bloqueo ni nada falsificado que se abriera o se verificara.
- **Compatibilidad.** En cada ejecución se leen datos escritos por 0.1.4 y por
  0.2.0.
- **Todas las plataformas.** Cada uno de los ocho binarios se compila y se
  prueba en su propio sistema operativo y arquitectura antes de poder
  publicarse (el binario de macOS Intel se ejecuta bajo Rosetta). Antes de
  publicar, los paquetes npm ya empaquetados se instalan en un proyecto vacío
  y se usan.
- **Navegadores.** La versión WebAssembly ejecuta la misma batería de pruebas
  en Node.js y dentro de Chromium, Firefox y WebKit: en una página con la
  Content-Security-Policy recomendada, en una página cuya política prohíbe
  WebAssembly y en un web worker. Cada navegador intercambia mensajes y firmas
  con la versión nativa en los dos sentidos. Los ejemplos de React, Next.js y
  Angular se compilan y se manejan en un navegador en cada ejecución.
- **Publicaciones firmadas.** Los paquetes npm llevan **provenance** (se
  verifica con `npm audit signatures`); los binarios van firmados con
  **cosign** y adjuntos a cada release de GitHub.
- **Sin oráculo.** `open` da un único error genérico para clave equivocada,
  mensaje modificado o datos asociados distintos.
- **Entropía del sistema.** Toda la aleatoriedad viene del sistema operativo,
  a través de `getrandom`. En un navegador es `crypto.getRandomValues`.

## Qué no hace

- No guarda ni rota claves. Proteger la clave secreta es cosa tuya (un HSM, un
  KMS, un gestor de secretos); nunca la guardes junto a los datos cifrados.
- `seal` no tiene secreto hacia adelante del lado del destinatario: quien
  consiga la clave secreta más tarde puede abrir todo lo cifrado para ella.
- Los mensajes se cifran en memoria, de una pieza. No hay modo de flujo
  (streaming).

Los cambios están en [CHANGELOG.md](CHANGELOG.md). Para reportar una
vulnerabilidad, ver [SECURITY.md](SECURITY.md).

## Guías

<!-- guides:es:start -->
<!-- Generated by scripts/build-docs.mjs from site/. -->

- [¿AES-256 es seguro frente a la computación cuántica? Cifrado simétrico, hashes y el algoritmo de Grover](https://cjmont.github.io/pqc-vault/es/aes-256-y-computacion-cuantica/): Qué le hace una computadora cuántica a AES y a las funciones hash, y dónde está la verdadera debilidad de un sistema cifrado con AES.
- [Encriptación postcuántica en Angular: un servicio que cifra en el navegador](https://cjmont.github.io/pqc-vault/es/encriptacion-postcuantica-angular/): Un servicio de Angular que cifra lo que escribe el usuario antes de que salga de la página, con signals, HttpClient y un chunk diferido.
- [Encriptación postcuántica en el navegador con JavaScript y WebAssembly](https://cjmont.github.io/pqc-vault/es/encriptacion-postcuantica-navegador/): ML-KEM y ML-DSA en una página web: un import, ninguna configuración y los mismos bytes que en el servidor.
- [Capturar ahora, descifrar después: la amenaza cuántica para los datos que envías hoy](https://cjmont.github.io/pqc-vault/es/capturar-ahora-descifrar-despues/): Por qué los datos cifrados que se graban hoy podrán leerse dentro de unos años, para qué datos importa y qué lo impide.
- [Cifrado híbrido postcuántico: por qué se usan juntos X25519 y ML-KEM](https://cjmont.github.io/pqc-vault/es/cifrado-hibrido-postcuantico/): Un intercambio de claves clásico y uno postcuántico, combinados para que un atacante tenga que romper los dos.
- [Cómo cifrar un archivo en Java con criptografía postcuántica](https://cjmont.github.io/pqc-vault/es/cifrar-archivos-java/): De un archivo en disco a una copia cifrada que solo puede abrir quien tiene la clave secreta.
- [Criptografía postcuántica en Java: ML-KEM y ML-DSA en el JDK](https://cjmont.github.io/pqc-vault/es/criptografia-postcuantica-java/): Qué JDK necesitas, dos ejemplos que se ejecutan y lo que el JDK te deja a ti cuando cifras datos.
- [Rotación de claves en Java: identificadores de clave y recifrado](https://cjmont.github.io/pqc-vault/es/rotacion-de-claves-java/): Cómo cambiar una clave de cifrado mientras el servicio sigue funcionando, con un ejemplo completo en Java.
- [ML-DSA en Java: cómo firmar y verificar con ML-DSA-65](https://cjmont.github.io/pqc-vault/es/ml-dsa-en-java/): Firmas digitales postcuánticas en Java, de la primera firma a un webhook que puedes verificar.
- [ML-KEM en Java: cómo cifrar datos con ML-KEM-768](https://cjmont.github.io/pqc-vault/es/ml-kem-en-java/): Qué te da ML-KEM, qué no te da, y un ejemplo completo en Java que cifra con ML-KEM-768.
- [Encriptación postcuántica en Java 8, 11, 17 y 21](https://cjmont.github.io/pqc-vault/es/encriptacion-postcuantica-java-8-11-17/): Qué versiones de Java tienen ML-KEM y ML-DSA, cómo comprobar la que usas y cómo cifrar en cualquiera de ellas.
- [Encriptación postcuántica en Spring Boot: cifrar columnas de la base de datos](https://cjmont.github.io/pqc-vault/es/encriptacion-postcuantica-spring-boot/): Un servicio Spring Boot que guarda datos personales cifrados con criptografía postcuántica, archivo por archivo.
- [Encriptación postcuántica en Java: tutorial paso a paso](https://cjmont.github.io/pqc-vault/es/encriptacion-postcuantica-java/): De la dependencia de Maven a registros cifrados y mensajes firmados, con código que puedes copiar y ejecutar.
- [Migración a la criptografía postcuántica: plazos y lista de pasos](https://cjmont.github.io/pqc-vault/es/migracion-criptografia-postcuantica/): Las fechas que se aplican, qué cambiar primero y los pasos que un equipo de software puede empezar este trimestre.
- [Firmas digitales postcuánticas: qué es ML-DSA y cómo usarlo](https://cjmont.github.io/pqc-vault/es/firmas-digitales-postcuanticas-ml-dsa/): El sustituto postcuántico de las firmas RSA y de curva elíptica: las opciones, los tamaños, cuándo cambiar y cómo firmar.
- [ML-KEM explicado: qué es, cómo funciona y en qué se diferencia de Kyber](https://cjmont.github.io/pqc-vault/es/ml-kem-y-kyber/): El estándar postcuántico para acordar claves: cómo funciona, cuánto ocupa y qué cambió respecto a Kyber.
- [Encriptación postcuántica en Next.js: sellar en el navegador, abrir en un Route Handler](https://cjmont.github.io/pqc-vault/es/encriptacion-postcuantica-nextjs/): Qué parte de una aplicación Next.js cifra, qué parte descifra y los tres ajustes que hacen que compile.
- [Estándares postcuánticos del NIST: FIPS 203, FIPS 204 y FIPS 205 explicados](https://cjmont.github.io/pqc-vault/es/estandares-postcuanticos-nist/): Para qué sirve cada estándar, cuánto ocupan sus claves, qué significan las categorías de seguridad y qué plazos hay.
- [Encriptación postcuántica en Node.js: tutorial paso a paso](https://cjmont.github.io/pqc-vault/es/encriptacion-postcuantica-nodejs/): De un proyecto vacío a registros cifrados y mensajes firmados, con código que puedes pegar y ejecutar.
- [Encriptación postcuántica: qué es y cómo empezar a usarla](https://cjmont.github.io/pqc-vault/es/encriptacion-postcuantica/): Cifrado que sigue siendo seguro cuando el atacante tiene una computadora cuántica. Qué es, qué algoritmos son estándar y cómo usarlo hoy.
- [Encriptación postcuántica en Python: tutorial paso a paso](https://cjmont.github.io/pqc-vault/es/encriptacion-postcuantica-python/): De pip install a registros cifrados y mensajes firmados, con código que puedes copiar y ejecutar.
- [Computación cuántica y encriptación: qué puede romper una computadora cuántica y qué no](https://cjmont.github.io/pqc-vault/es/computacion-cuantica-y-encriptacion/): Qué cifrado rompe una computadora cuántica (u ordenador cuántico), cuál no, a qué distancia está eso y qué cambiar hoy.
- [Encriptación cuántica y encriptación postcuántica: en qué se diferencian y cuál necesitas](https://cjmont.github.io/pqc-vault/es/encriptacion-cuantica-vs-postcuantica/): Dos cosas con nombres parecidos. Una necesita hardware especial, la otra es una actualización de software.
- [Encriptación postcuántica en React: cifrar un formulario en el navegador de forma segura](https://cjmont.github.io/pqc-vault/es/encriptacion-postcuantica-react/): Cómo un componente de React cifra lo que escribe el usuario antes de que salga de la página, y las reglas que lo mantienen seguro.
- [Encriptación postcuántica en Rust: tutorial paso a paso](https://cjmont.github.io/pqc-vault/es/encriptacion-postcuantica-rust/): De cargo add a registros cifrados y mensajes firmados, con programas que puedes compilar y ejecutar.
- [El algoritmo de Shor: cómo una computadora cuántica rompe RSA y las curvas elípticas](https://cjmont.github.io/pqc-vault/es/algoritmo-de-shor/): El algoritmo cuántico detrás de la amenaza al cifrado actual: qué hace, qué tamaño de máquina necesita y qué no puede romper.

<!-- guides:es:end -->

## Preguntas frecuentes

<!-- faq:es:start -->
<!-- Generated by scripts/build-docs.mjs from site/. -->

### ¿Qué es pqc-vault?

pqc-vault es una librería de código abierto (Apache-2.0) para Node.js, el navegador, Python, Java y Rust que cifra y firma datos con un algoritmo clásico y uno post-cuántico a la vez. El cifrado combina X25519 con ML-KEM-768 y AES-256-GCM. Las firmas combinan Ed25519 con ML-DSA-65. Un atacante tiene que romper los dos algoritmos de cada pareja.

### ¿Qué es el cifrado post-cuántico híbrido?

El cifrado post-cuántico híbrido deriva una sola clave de cifrado de dos intercambios de claves: uno clásico (X25519 en pqc-vault) y uno post-cuántico (ML-KEM-768). Los datos siguen siendo confidenciales mientras uno de los dos no se rompa. Protege frente a un futuro ordenador cuántico sin renunciar a algoritmos que se han estudiado durante décadas.

### ¿Qué significa "capturar ahora, descifrar después" (harvest now, decrypt later)?

Es un ataque en el que los datos cifrados se graban hoy y se guardan hasta que un ordenador cuántico pueda romper el intercambio de claves que los protegía. Los datos que deben seguir siendo secretos durante años, como datos personales, registros financieros y documentos de identidad, ya están expuestos a él. Cifrar con un intercambio de claves post-cuántico como ML-KEM elimina esa exposición para todo lo que se cifre desde ese momento.

### ¿Es pqc-vault seguro frente a ordenadores cuánticos?

No se conoce ningún ataque cuántico contra ML-KEM-768 y ML-DSA-65, los algoritmos post-cuánticos que usa pqc-vault. El NIST los estandarizó en FIPS 203 y FIPS 204 y sitúa estos conjuntos de parámetros en la categoría de seguridad 3. Ningún algoritmo está demostrado irrompible, y por eso pqc-vault mantiene un algoritmo clásico en cada pareja. La librería no es un módulo validado FIPS 140-3 y no ha tenido una auditoría de seguridad independiente hecha por terceros.

### ¿Cómo cifro datos con ML-KEM en Node.js?

Instala pqc-vault con `npm install pqc-vault`, crea un par de claves con `generateKeypair()` y llama a `seal(data, publicKey)`. Para descifrar, llama a `open(sealed, secretKey)`. `seal` hace un intercambio X25519 y una encapsulación ML-KEM-768, deriva de los dos una clave AES-256-GCM con HKDF-SHA256 y cifra los datos. El resultado ocupa 1155 bytes más que la entrada.

### ¿Cómo firmo datos con ML-DSA en Node.js?

Crea un par de claves con `generateSigningKeypair()`, firma con `sign(message, secretKey)` y comprueba con `verify(message, signature, publicKey)`, que devuelve `true` o `false`. La firma es híbrida: una firma Ed25519 y una firma ML-DSA-65, 3379 bytes en total, y las dos deben verificar.

### ¿Cómo cifro en el navegador, en React o en Angular?

Importa `pqc-vault/web` del mismo paquete de npm. Se ejecuta como WebAssembly con las mismas funciones: `seal(data, publicKey)` cifra en la página hacia la clave pública del servidor, y el servidor abre con `open(sealed, secretKey)`. No hay nada que configurar en el empaquetador. Deja las claves secretas en el servidor y dale a la página solo claves públicas.

### ¿Cómo cifro datos con ML-KEM en Python?

Instala pqc-vault con `pip install pqc-vault`, crea un par de claves con `pqc_vault.generate_keypair()` y llama a `pqc_vault.seal(data, public_key)`. Para descifrar, llama a `pqc_vault.open(sealed, secret_key)`. Las funciones reciben y devuelven `bytes`, y el mensaje cifrado es el mismo que leen el paquete de Node.js y el crate de Rust. Hace falta Python 3.9 o superior.

### ¿Cómo cifro datos con ML-KEM en Java?

Añade la dependencia `io.github.cjmont:pqc-vault` desde Maven Central, crea un par de claves con `PqcVault.generateKeypair()` y llama a `PqcVault.seal(data, keys.publicKey())`. Para descifrar, llama a `PqcVault.open(sealed, keys.secretKey())`. Los métodos reciben y devuelven `byte[]`, y el mensaje cifrado es el mismo que leen los paquetes de Node.js, Python y Rust. Hace falta Java 8 o superior.

### ¿Qué algoritmos usa pqc-vault?

X25519 (RFC 7748) y ML-KEM-768 (FIPS 203) para el intercambio de claves, HKDF-SHA256 (RFC 5869) para derivar la clave, AES-256-GCM para cifrar, y Ed25519 (RFC 8032) con ML-DSA-65 (FIPS 204) para las firmas. ML-KEM es el estándar que salió de Kyber, y ML-DSA el que salió de Dilithium.

### ¿Cuánto ocupan las claves, los mensajes cifrados y las firmas?

Una clave pública de cifrado ocupa 1222 bytes y su clave secreta 2438 bytes. Un mensaje cifrado ocupa 1155 bytes más que los datos. Una clave pública de firma híbrida ocupa 1990 bytes, su clave secreta 70 bytes y una firma 3379 bytes.

### ¿Qué plataformas admite pqc-vault?

Node.js 20 o superior en Linux (glibc 2.17 o superior, y musl como Alpine), macOS (Intel y Apple silicon) y Windows, en x64 y arm64. El paquete de npm trae binarios precompilados para esas ocho plataformas, así que al instalar no se compila nada. Funciona con ESM y CommonJS e incluye tipos de TypeScript. En un navegador, el mismo paquete de npm se ejecuta como WebAssembly, con `pqc-vault/web`. El paquete de Python necesita CPython 3.9 o superior y trae wheels para las mismas ocho plataformas. El paquete de Java necesita Java 8 o superior y lleva la librería nativa de las mismas ocho plataformas dentro de un solo JAR. El crate de Rust necesita Rust 1.89 o superior.

### ¿Implementa pqc-vault la criptografía por su cuenta?

No. ML-KEM y ML-DSA vienen de libcrux, que está formalmente verificado, y las primitivas clásicas vienen de los proyectos RustCrypto y dalek. pqc-vault es la capa de encima: los formatos de claves y mensajes, la construcción híbrida, la validación de las entradas y el empaquetado.

### ¿Cómo se prueba pqc-vault?

El backend pasa 150 de 150 vectores ACVP del NIST y 1653 de 1653 vectores de Project Wycheproof. Las pruebas incluyen una reimplementación independiente de las construcciones híbridas, prueban cada cambio de un solo bit de un mensaje cifrado e incluyen objetivos de fuzzing. Cada uno de los ocho binarios precompilados se prueba en su propia plataforma antes de publicarse.

### ¿Puede pqc-vault 0.2 leer datos escritos por 0.1?

Sí. La versión 0.2.0 abre todos los mensajes, claves y firmas escritos por 0.1.x. Lo que 0.2.0 escribe por defecto es un formato más nuevo que 0.1.x no puede leer, así que actualiza primero todos los lectores. Mientras tanto, `seal(data, key, { suite: 1 })` sigue escribiendo el formato antiguo. La versión 0.3.0 escribe los mismos bytes que 0.2.0.

### ¿Gestiona o guarda claves pqc-vault?

No. Crea claves y las usa, y deja a tu cargo guardarlas y rotarlas. Guarda la clave secreta en un HSM, un KMS o un gestor de secretos, nunca junto a los datos que protege.

<!-- faq:es:end -->

## Licencia

[Apache-2.0](LICENSE)
