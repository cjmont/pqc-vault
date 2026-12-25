---
key: ml-kem
slug: ml-kem-vs-kyber
headline: ML-KEM explained: what it is, how it works and how it differs from Kyber
title: ML-KEM vs Kyber: what ML-KEM is and what changed
description: ML-KEM is the NIST post-quantum standard for agreeing on keys (FIPS 203). How a KEM works, its three parameter sets, and why ML-KEM does not interoperate with Kyber.
tagline: The post-quantum standard for agreeing on keys: how it works, how big it is, and what changed from Kyber.
about: Kyber | https://en.wikipedia.org/wiki/Kyber
---

## What is ML-KEM? {#what}

ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism) is the post-quantum algorithm that NIST standardised in FIPS 203 for agreeing on a secret key over a public channel. It replaces the key exchanges that a quantum computer would break: RSA key transport, Diffie-Hellman and elliptic-curve Diffie-Hellman. It was derived from CRYSTALS-Kyber, the algorithm that won the NIST competition.

No quantum attack is known against it. Its security rests on the Module Learning With Errors problem, a problem over lattices for which no efficient algorithm is known on ordinary or quantum computers.

## How a key-encapsulation mechanism works {#kem}

A key-encapsulation mechanism (KEM) has three operations:

- **Key generation.** The recipient creates a public encapsulation key and a secret decapsulation key, and publishes the first.
- **Encapsulation.** The sender uses the public key to produce two things: a ciphertext, which is sent, and a 32-byte shared secret, which is kept.
- **Decapsulation.** The recipient uses the secret key and the ciphertext to compute the same 32-byte shared secret.

The shared secret then feeds a key derivation function, and the derived key encrypts the data with a symmetric cipher such as AES-256-GCM. A KEM never encrypts the data itself.

## Parameter sets {#sizes}

| Parameter set | Security category | Encapsulation key | Decapsulation key | Ciphertext |
| --- | --- | --- | --- | --- |
| ML-KEM-512 | 1 | 800 bytes | 1632 bytes | 768 bytes |
| ML-KEM-768 | 3 | 1184 bytes | 2400 bytes | 1088 bytes |
| ML-KEM-1024 | 5 | 1568 bytes | 3168 bytes | 1568 bytes |

NIST recommends ML-KEM-768 as the default. It is the parameter set that TLS 1.3 in browsers and OpenSSH use, combined with X25519.

![Bytes exchanged to agree on a key with X25519 and with each ML-KEM parameter set.](figure:key-agreement-bytes)

## ML-KEM vs Kyber: what changed {#kyber}

ML-KEM is Kyber with a small number of changes made during standardisation. They are enough for the two to produce different results:

| | Kyber (round 3) | ML-KEM (FIPS 203) |
| --- | --- | --- |
| Shared secret | Derived by hashing an intermediate key together with the ciphertext | Output directly, always 32 bytes |
| Encapsulation randomness | Hashed before use | Used as it is generated |
| Input checks | Not required | The encapsulation key and the decapsulation key must be checked |
| Key generation | The seed is expanded on its own | The parameter set is mixed into the seed expansion |
| Interoperates with | Other Kyber implementations | Other ML-KEM implementations |

An implementation of Kyber and an implementation of ML-KEM cannot talk to each other, even at the same security level. Libraries and protocols that shipped Kyber during the competition have moved, or are moving, to ML-KEM. New systems should use ML-KEM.

## Why it is used in hybrid mode {#hybrid}

ML-KEM is newer than the elliptic curves it replaces, so most deployments run it together with X25519 and derive the key from both. The data stays safe if either one holds. The details are in [Hybrid post-quantum encryption]({{page:hybrid-encryption}}).

## Using ML-KEM-768 from Node.js {#use}

[pqc-vault]({{page:index}}) wraps ML-KEM-768, X25519 and AES-256-GCM in two functions. `seal` runs the encapsulation and encrypts, and `open` runs the decapsulation and decrypts. The ML-KEM implementation comes from libcrux, which is formally verified, and both keys are checked as FIPS 203 requires.

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

const sealed = await seal(Buffer.from("wire transfer 0042"), publicKey);
console.log(sealed.length - 18); // 1155 bytes added: X25519 key, ML-KEM ciphertext, nonce, tag, header

console.log((await open(sealed, secretKey)).toString()); // wire transfer 0042
```

## Frequently asked questions {#faq}

### Is ML-KEM the same as Kyber?

Not exactly. ML-KEM is the standardised form of CRYSTALS-Kyber, published as FIPS 203 in August 2024. The changes are small, but the two do not interoperate.

### Is ML-KEM quantum-safe?

No quantum attack is known against ML-KEM, and NIST standardised it for that purpose. No public-key algorithm is proven unbreakable, which is one reason it is usually deployed together with a classical algorithm.

### Is ML-KEM-768 enough, or should I use ML-KEM-1024?

ML-KEM-768 is the default NIST recommends and sits at security category 3, comparable to AES-192. ML-KEM-1024 gives category 5 with larger keys and ciphertexts. Some government policies for the most sensitive systems, such as the CNSA 2.0 suite of the NSA, require ML-KEM-1024.

### Can ML-KEM encrypt a message directly?

No. ML-KEM only produces a shared secret. The message is encrypted with a symmetric cipher under a key derived from that secret, which is what a library such as pqc-vault does for you.

### How fast is ML-KEM?

In computing time it is comparable to an elliptic-curve key exchange, and often faster. The cost is in size: about 1.2 kB for the public key and 1.1 kB for the ciphertext with ML-KEM-768.

## Sources {#sources}

- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- NIST, [IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- IETF, [Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
- OpenSSH, [Post-Quantum Cryptography](https://www.openssh.com/pq.html)
- [libcrux](https://github.com/cryspen/libcrux), the formally verified implementation that pqc-vault uses
