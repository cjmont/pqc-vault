---
key: ml-dsa
slug: post-quantum-signatures-ml-dsa
headline: Post-quantum digital signatures: ML-DSA explained
title: Post-quantum digital signatures: ML-DSA explained
description: ML-DSA is the NIST post-quantum standard for digital signatures (FIPS 204). How it compares with SLH-DSA and Falcon, its sizes and when to switch.
tagline: The post-quantum replacement for RSA and elliptic-curve signatures: the options, the sizes, when to switch and how to sign.
about: Digital signature | https://en.wikipedia.org/wiki/Digital_signature
---

## What is a post-quantum digital signature? {#what}

A post-quantum digital signature is a signature made with an algorithm that a quantum computer is not known to break. The signatures in use today, RSA, ECDSA and Ed25519, rest on problems that Shor's algorithm solves, so a large quantum computer could compute a private key from its public key and forge signatures with it.

ML-DSA (Module-Lattice-Based Digital Signature Algorithm) is the general-purpose replacement. NIST standardised it in FIPS 204 in August 2024, derived from CRYSTALS-Dilithium.

## The post-quantum signature options {#options}

| Algorithm | Standard | Built on | Signature size | Best for |
| --- | --- | --- | --- | --- |
| ML-DSA | FIPS 204 | Lattices | 2420 to 4627 bytes | General use |
| SLH-DSA | FIPS 205 | Hash functions | 7856 to 49856 bytes | A conservative alternative where signatures are rare |
| Falcon (FN-DSA) | In development | Lattices | About 666 to 1280 bytes | Where signature size matters most |
| LMS and XMSS | NIST SP 800-208 | Hash functions | A few kilobytes | Firmware and software signing, with strict key state |

LMS and XMSS are stateful: each one-time key may sign a single message, so the signer must keep track of which ones were used. NIST does not intend them for general use.

## ML-DSA sizes {#sizes}

| Parameter set | Security category | Public key | Secret key | Signature |
| --- | --- | --- | --- | --- |
| ML-DSA-44 | 2 | 1312 bytes | 2560 bytes | 2420 bytes |
| ML-DSA-65 | 3 | 1952 bytes | 4032 bytes | 3309 bytes |
| ML-DSA-87 | 5 | 2592 bytes | 4896 bytes | 4627 bytes |

An Ed25519 public key is 32 bytes and its signature 64 bytes, so the change is mostly one of size. Signing and verifying with ML-DSA are fast on ordinary processors.

![Signature sizes in bytes: Ed25519 and RSA-2048 next to Falcon, ML-DSA and SLH-DSA.](figure:signature-sizes)

## How urgent are signatures? {#urgency}

Less urgent than encryption, but not optional. A signature cannot be forged retroactively: a signature checked today was valid today, whatever happens later. That makes signatures different from encrypted data, which can be recorded now and decrypted later.

What matters is how long a signing key or a signed object must be trusted:

- **Short-lived signatures**, such as a login challenge, are at risk only once a quantum computer exists.
- **Long-lived keys**, such as root certificates and the firmware signing keys built into devices, must still be trusted in ten or twenty years, so they should move first.
- **Signed documents** that must be verifiable for decades, such as contracts and records, need a signature that nobody will be able to forge then.

NIST's transition plan deprecates RSA, ECDSA and EdDSA signatures after 2030 and disallows them under its standards after 2035.

## Hybrid signatures {#hybrid}

A hybrid signature is two signatures on the same message, one classical and one post-quantum, and it is valid only if both verify. A forger would have to break both algorithms. It protects against a quantum computer and against a flaw being found in the newer algorithm or in its implementation.

## Signing with ML-DSA in Node.js {#use}

[pqc-vault]({{page:index}}) signs with Ed25519 and ML-DSA-65 together. A context says what the signature is for, so a signature made for one purpose cannot be replayed for another.

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault";

const { publicKey, secretKey } = await generateSigningKeypair();
const order = Buffer.from("pay 250.00 EUR to ES9121000418450200051332");
const context = Buffer.from("payment-order");

const signature = await sign(order, secretKey, { context });
console.log(signature.length); // 3379 bytes: Ed25519 + ML-DSA-65

console.log(await verify(order, signature, publicKey, { context })); // true
console.log(await verify(order, signature, publicKey, { context: Buffer.from("login") })); // false
```

Always check the value `verify` returns: it resolves to `false` for a signature that does not verify.

## Frequently asked questions {#faq}

### Is ML-DSA the same as Dilithium?

ML-DSA is the standardised form of CRYSTALS-Dilithium, published as FIPS 204. NIST made changes during standardisation, so signatures made by Dilithium implementations from the competition do not verify with ML-DSA.

### Can a quantum computer forge an Ed25519 or RSA signature?

A large enough one could. Shor's algorithm recovers the private key from the public key for RSA, ECDSA and Ed25519. No quantum computer built so far is able to do it.

### Why are post-quantum signatures so large?

The mathematical problems that resist quantum computers need larger keys and signatures than elliptic curves. An ML-DSA-65 signature is 3309 bytes where Ed25519 needs 64. For most applications that is acceptable. It matters in protocols that carry many signatures, such as certificate chains.

### Should I use ML-DSA or SLH-DSA?

ML-DSA for general use: it is fast and its signatures are much smaller. SLH-DSA depends only on hash functions, which makes it the conservative choice for a few long-lived signatures, such as firmware.

### What is a signature context?

A context is a short label, up to 255 bytes, that is bound into the signature. Verification succeeds only with the same context, so a signature made for a login cannot be presented as a payment order.

## Sources {#sources}

- NIST, [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- NIST, [FIPS 205: Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final)
- NIST, [SP 800-208: Recommendation for Stateful Hash-Based Signature Schemes](https://csrc.nist.gov/pubs/sp/800/208/final)
- NIST, [IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [Falcon](https://falcon-sign.info/), the signature scheme that FN-DSA is derived from
