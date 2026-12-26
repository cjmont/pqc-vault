---
key: index
headline: pqc-vault
title: pqc-vault: post-quantum encryption for Node.js, Python, Java and Rust
description: Open-source library that encrypts with X25519 + ML-KEM-768 and signs with Ed25519 + ML-DSA-65. One small API for Node.js, the browser, Python, Java and Rust, built on libcrux.
tagline: Hybrid post-quantum encryption and signatures for Node.js, the browser, Python, Java and Rust.
---

## What is pqc-vault? {#what}

pqc-vault is an open-source library for Node.js, the browser, Python, Java and Rust that encrypts and signs data with a classical algorithm and a post-quantum algorithm at the same time. An attacker has to break **both** algorithms of a pair. It protects data today against "harvest now, decrypt later": traffic and files that are recorded now to be decrypted once a quantum computer exists.

| | Classical | Post-quantum | Combined by |
| --- | --- | --- | --- |
| Encryption (`seal` / `open`) | X25519 | ML-KEM-768 | HKDF-SHA256, then AES-256-GCM |
| Signatures (`sign` / `verify`) | Ed25519 | ML-DSA-65 | both signatures must verify |

- **Current version:** {{version}} ({{date}}), the same number on npm, PyPI, Maven Central and crates.io.
- **License:** Apache-2.0. Free to use, also commercially.
- **Runtimes:** Node.js 20 or newer (ESM and CommonJS, TypeScript types included), browsers as WebAssembly (`pqc-vault/web`), Python 3.9 or newer, Java 8 or newer and Rust 1.89 or newer.
- **Standards:** ML-KEM-768 is specified in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and ML-DSA-65 in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). NIST rates both parameter sets at security category 3.
- **Backend:** ML-KEM and ML-DSA come from [libcrux](https://github.com/cryspen/libcrux), which is formally verified. pqc-vault implements no cryptographic primitive by hand.
- **Source:** [github.com/cjmont/pqc-vault](https://github.com/cjmont/pqc-vault). Packages on [npm](https://www.npmjs.com/package/pqc-vault), [PyPI](https://pypi.org/project/pqc-vault/), [Maven Central](https://central.sonatype.com/artifact/io.github.cjmont/pqc-vault) and [crates.io](https://crates.io/crates/pqc-vault).

A quantum computer running Shor's algorithm breaks X25519 and Ed25519. No quantum attack of that kind is known against ML-KEM and ML-DSA. The classical half stays in case the newer lattice-based schemes turn out weaker than expected.

## Install {#install}

```bash
npm install pqc-vault      # Node.js 20 or newer
pip install pqc-vault      # Python 3.9 or newer
cargo add pqc-vault        # Rust 1.89 or newer
```

For Java 8 or newer, add the dependency from Maven Central:

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>{{version}}</version>
</dependency>
```

`npm install`, `pip install` and the Java dependency do not compile anything. Prebuilt binaries are published for eight platforms:

| | x64 | arm64 |
| --- | --- | --- |
| Linux (glibc 2.17 or newer) | yes | yes |
| Linux (musl, Alpine) | yes | yes |
| macOS | yes (Intel) | yes (Apple silicon) |
| Windows | yes | yes |

## Encrypt and decrypt in Node.js {#encrypt}

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

const record = Buffer.from(JSON.stringify({ iban: "ES91...", dni: "12345678Z" }));

const sealed = await seal(record, publicKey); // safe to store or send
const recovered = await open(sealed, secretKey); // only the secret key opens it

console.log(JSON.parse(recovered.toString()));
```

`seal` needs only the public key, so the servers that encrypt never hold the key that decrypts. A sealed message is 1155 bytes longer than the data.

### Tie a message to where it belongs with associated data

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();
const data = Buffer.from("account holder: Ada Lovelace");

const aad = Buffer.from("customer:42/profile");
const sealed = await seal(data, publicKey, { aad });

await open(sealed, secretKey, { aad }); // ok
await open(sealed, secretKey, { aad: Buffer.from("customer:43/profile") }).catch((error) => {
  console.log(error.code); // ERR_PQC_DECRYPTION_FAILED
});
```

The associated data is authenticated with the message but not stored in it. A sealed blob copied to another record, tenant or field does not open there.

## Sign and verify in Node.js {#sign}

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault";

const { publicKey, secretKey } = await generateSigningKeypair();

const order = Buffer.from("transfer 1000 EUR");
const signature = await sign(order, secretKey);

console.log(await verify(order, signature, publicKey)); // true
console.log(await verify(Buffer.from("transfer 9999 EUR"), signature, publicKey)); // false
```

A signature is 3379 bytes: an Ed25519 signature followed by an ML-DSA-65 signature. It is valid only if both verify. `verify` resolves to `false` for a signature that does not verify, so always check its result.

### Say what a signature is for with a context

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault";

const { publicKey, secretKey } = await generateSigningKeypair();
const message = Buffer.from("challenge 7f3a");

const signature = await sign(message, secretKey, { context: Buffer.from("login") });

console.log(await verify(message, signature, publicKey, { context: Buffer.from("login") })); // true
console.log(await verify(message, signature, publicKey, { context: Buffer.from("payment-order") })); // false
```

A signature verifies only under the context it was made with, so a signed login challenge cannot be replayed as a payment order.

### CommonJS

```cjs
const { generateKeypair, seal, open } = require("pqc-vault");

async function main() {
  const { publicKey, secretKey } = await generateKeypair();
  const sealed = await seal(Buffer.from("hello"), publicKey);
  console.log((await open(sealed, secretKey)).toString()); // hello
}

main();
```

## Use it in the browser {#browser}

The same npm package runs in a web page. Import `pqc-vault/web`: it is the same Rust core compiled to WebAssembly, with the same functions, and it reads and writes the same bytes as every other package. There is nothing to configure in the bundler.

```js
import { generateKeypair, open } from "pqc-vault";
import { seal } from "pqc-vault/web";

// The server creates the keys and publishes the public one.
const { publicKey, secretKey } = await generateKeypair();

// The page encrypts to it. `sealed` is a Uint8Array.
const sealed = await seal(new TextEncoder().encode("typed by the user"), publicKey);

// Only the server can open it.
console.log((await open(sealed, secretKey)).toString()); // typed by the user
```

A page encrypts with public keys and verifies signatures. Secret keys stay on the server. The guide [pqc-vault in the browser]({{page:browser-guide}}) covers loading, the Content-Security-Policy and the limits, and there are tutorials with sample projects for [React]({{page:react-tutorial}}), [Next.js]({{page:nextjs-tutorial}}) and [Angular]({{page:angular-tutorial}}).

## Use it from Rust {#rust}

```rust
use pqc_vault::{ensure_valid, generate_keypair, generate_signing_keypair, open, seal, sign};

fn main() -> Result<(), pqc_vault::Error> {
    // Encryption: X25519 + ML-KEM-768, then AES-256-GCM.
    let (public_key, secret_key) = generate_keypair()?;
    let sealed = seal(b"customer record", &public_key)?;
    assert_eq!(open(&sealed, &secret_key)?, b"customer record");

    // Signatures: Ed25519 + ML-DSA-65.
    let (verifying_key, signing_key) = generate_signing_keypair()?;
    let signature = sign(b"transfer 1000 EUR", &signing_key)?;
    ensure_valid(b"transfer 1000 EUR", &signature, &verifying_key)?;
    Ok(())
}
```

The Rust crate has the same operations as plain functions over byte slices. The full reference is on [docs.rs](https://docs.rs/pqc-vault).

## Use it from Python {#python}

```python
import pqc_vault

# Encryption: X25519 + ML-KEM-768, then AES-256-GCM.
public_key, secret_key = pqc_vault.generate_keypair()
sealed = pqc_vault.seal(b"customer record", public_key)
assert pqc_vault.open(sealed, secret_key) == b"customer record"

# Signatures: Ed25519 + ML-DSA-65.
verifying_key, signing_key = pqc_vault.generate_signing_keypair()
signature = pqc_vault.sign(b"transfer 1000 EUR", signing_key)
assert pqc_vault.verify(b"transfer 1000 EUR", signature, verifying_key)
```

The Python package has the same operations as functions over `bytes`, with type hints and one exception class per kind of error. It reads what the Node.js package and the Rust crate write, and the other way round. The step-by-step guide is [Post-quantum encryption in Python]({{page:python-tutorial}}).

## Use it from Java {#java}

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

The Java package is one JAR with no dependencies, for Java 8 or newer. Every operation is a static method of `PqcVault` over `byte[]`, with one exception class per kind of error. It reads what the Node.js package, the Python package and the Rust crate write, and the other way round. The step-by-step guide is [Post-quantum encryption in Java]({{page:java-tutorial}}). There are also pages for [Spring Boot]({{page:java-spring-boot}}), [files]({{page:java-file}}), [key rotation]({{page:java-key-rotation}}) and [Java 8, 11, 17 and 21]({{page:java-older}}).

## API {#api}

In Node.js every function takes `Uint8Array` or `Buffer` and returns a promise. In the browser, `pqc-vault/web` has the same functions and resolves to `Uint8Array`.

| Function | What it does |
| --- | --- |
| `generateKeypair()` | Creates an encryption key pair: `{ publicKey, secretKey }`. |
| `seal(data, publicKey, { aad?, suite? })` | Encrypts `data` to a public key. |
| `open(sealed, secretKey, { aad? })` | Decrypts a sealed message. |
| `generateSigningKeypair({ algorithm? })` | Creates a signing key pair, hybrid by default. |
| `sign(message, secretKey, { context? })` | Signs a message. |
| `verify(message, signature, publicKey, { context? })` | Resolves to `true` or `false`. |
| `publicKeyFromSecret(secretKey)` | Recomputes the public key of a secret key. |

Every failure is a `PqcVaultError` with a stable `code`, for example `ERR_PQC_INVALID_KEY` or `ERR_PQC_DECRYPTION_FAILED`. `open` reports the same failure for a wrong key, a modified message and different associated data, so an attacker cannot tell them apart.

## How it works {#how}

**Encryption.** `seal` checks the recipient key, runs an ephemeral X25519 exchange and an ML-KEM-768 encapsulation, and derives an AES-256-GCM key from both shared secrets with HKDF-SHA256. Breaking only X25519 or only ML-KEM does not give the key.

```text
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

**Signatures.** Both halves sign the same derived message, which includes the context and a hash of the signer's public key. Neither half is a valid signature outside this scheme.

```text
sign(message, secret_key, context):
  m' = "pqc-vault/v2/hybrid-sign" ‖ len(context) ‖ context
       ‖ SHA-256(signer public key) ‖ SHA-512(message)
  signature = Ed25519.sign(m') ‖ ML-DSA-65.sign(m')

verify: the Ed25519 half AND the ML-DSA-65 half must both verify
```

Keys, sealed messages and signatures are versioned byte strings that describe themselves. Version 0.2.0 reads everything that 0.1.x wrote.

![How pqc-vault combines X25519 and ML-KEM-768 into one AES-256-GCM key.](figure:hybrid-key)

## Sizes {#sizes}

| | Public key | Secret key | Output |
| --- | --- | --- | --- |
| Encryption | 1222 bytes | 2438 bytes | data + 1155 bytes |
| Hybrid signature | 1990 bytes | 70 bytes | 3379 bytes |
| ML-DSA-65 signature (keys from 0.1.x) | 1958 bytes | 4038 bytes | 3315 bytes |

![The bytes of a message sealed by pqc-vault. The fixed overhead is 1155 bytes.](figure:sealed-message)

## How it is tested {#tested}

- **NIST ACVP vectors:** 150 of 150 pass for ML-KEM-768 and ML-DSA-65 (key generation, encapsulation, decapsulation, key checks, signing, verification).
- **Project Wycheproof vectors:** 1653 of 1653 pass for X25519, Ed25519, AES-256-GCM, HKDF-SHA256, ML-KEM-768 and ML-DSA-65. Seventeen more ML-DSA vectors need an interface the backend does not expose and are not run.
- **Independent re-implementation:** a second implementation of the hybrid constructions lives in the test suite; each side must accept what the other produces.
- **Tampering:** every single-bit change of a sealed message is tried and must fail, as must truncated, extended and randomly corrupted inputs.
- **Fuzzing:** about 340,000 executions before release {{version}} found no panic, no hang and nothing forged that opened or verified.
- **Every platform:** each of the eight prebuilt binaries is tested on its own operating system and architecture before it can be published.
- **Browsers:** the WebAssembly build runs the same suite inside Chromium, Firefox and WebKit, and exchanges messages and signatures with the native build in both directions.
- **Signed releases:** npm packages carry provenance, and the prebuilt binaries are signed with cosign.

## What it does not do {#limits}

- It does not store or rotate keys. Protecting the secret key is up to you (an HSM, a KMS, a secrets manager).
- `seal` has no forward secrecy on the recipient side: whoever obtains the secret key later can open every message sealed to it.
- `seal` is anonymous. It does not prove who sealed a message; sign as well when the origin matters.
- Messages are sealed in memory, in one piece. There is no streaming mode.
- It is not a FIPS 140-3 validated module, and it has not had an independent third-party security audit.

## Frequently asked questions {#faq}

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

## Links {#links}

- Source code, issues and changelog: [github.com/cjmont/pqc-vault](https://github.com/cjmont/pqc-vault)
- Node.js package: [npmjs.com/package/pqc-vault](https://www.npmjs.com/package/pqc-vault)
- Python package: [pypi.org/project/pqc-vault](https://pypi.org/project/pqc-vault/)
- Java package: [io.github.cjmont:pqc-vault on Maven Central](https://central.sonatype.com/artifact/io.github.cjmont/pqc-vault)
- Rust crate: [crates.io/crates/pqc-vault](https://crates.io/crates/pqc-vault), reference on [docs.rs](https://docs.rs/pqc-vault)
- Reporting a vulnerability: [SECURITY.md](https://github.com/cjmont/pqc-vault/blob/main/SECURITY.md)
- Standards: [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [RFC 7748 (X25519)](https://www.rfc-editor.org/rfc/rfc7748), [RFC 8032 (Ed25519)](https://www.rfc-editor.org/rfc/rfc8032), [RFC 5869 (HKDF)](https://www.rfc-editor.org/rfc/rfc5869)
- This documentation as plain Markdown, for language models: [llms-full.txt](https://cjmont.github.io/pqc-vault/llms-full.txt)
