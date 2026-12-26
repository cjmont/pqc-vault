---
key: post-quantum-encryption
slug: post-quantum-encryption
headline: Post-quantum encryption: what it is and how to start using it
title: Post-quantum encryption: what it is and how to use it today
description: Post-quantum encryption protects data against an attacker with a quantum computer. The NIST algorithms (ML-KEM, ML-DSA), hybrid mode, and how to use it today.
tagline: Encryption that still holds when the attacker has a quantum computer. What it is, which algorithms are standard, and how to use it today.
about: Post-quantum cryptography | https://en.wikipedia.org/wiki/Post-quantum_cryptography
---

## What is post-quantum encryption? {#what}

Post-quantum encryption is encryption built on mathematical problems that neither ordinary computers nor quantum computers are known to solve efficiently. It runs on the hardware you already have: no quantum device is needed to use it. Other names for the same thing are post-quantum cryptography (PQC), quantum-resistant cryptography and quantum-safe cryptography.

It replaces the part of today's encryption that a quantum computer would break: the public-key algorithms used to agree on keys and to sign, such as RSA, Diffie-Hellman and elliptic curves. The symmetric ciphers that encrypt the data itself, such as AES-256, stay.

## Why it matters now {#why}

No quantum computer can break today's encryption yet. There are still three reasons to act before one can:

- **Harvest now, decrypt later.** Encrypted traffic and files can be recorded today and decrypted once a quantum computer exists. Data that has to stay secret for ten or twenty years is exposed from the moment it is sent or stored.
- **Migrations take years.** Finding every place where a system uses public-key cryptography and replacing it is slow work. Waiting for the threat to be visible leaves no time.
- **The standards are final, and so is the timetable.** NIST published the first three post-quantum standards in August 2024. Its transition plan (IR 8547, final since October 2026) deprecates the quantum-vulnerable public-key algorithms, RSA and elliptic curves among them, after 2030 and disallows them under NIST standards after 2035. United States federal agencies must move their most sensitive systems to post-quantum key establishment by the end of 2030.

![Harvest now, decrypt later: what happens to recorded traffic under a classical and under a hybrid key agreement.](figure:harvest-timeline)

## Which algorithms are post-quantum? {#algorithms}

| Standard | Algorithm | Known before as | Used for | Built on |
| --- | --- | --- | --- | --- |
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM | CRYSTALS-Kyber | Agreeing on an encryption key | Lattices |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA | CRYSTALS-Dilithium | Digital signatures | Lattices |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA | SPHINCS+ | Digital signatures | Hash functions |

NIST has selected two more algorithms whose standards are still being written: Falcon, for signatures, and HQC, chosen in 2025 as a second way to agree on keys that does not depend on lattices. ML-KEM is the one in general use today, and NIST recommends ML-KEM-768 as its default parameter set.

## What a quantum computer breaks {#breaks}

| Algorithm | Used for | Against a quantum computer |
| --- | --- | --- |
| RSA, Diffie-Hellman | Key exchange, signatures | Broken by Shor's algorithm |
| Elliptic curves (ECDH, ECDSA, X25519, Ed25519) | Key exchange, signatures | Broken by Shor's algorithm |
| AES-256 | Encrypting the data | Holds. Grover's algorithm leaves about 128 bits of security |
| SHA-256, SHA-3 | Hashing | Hold |
| ML-KEM, ML-DSA, SLH-DSA | Key agreement, signatures | No quantum attack is known |

The details are in [Quantum computing and encryption]({{page:quantum-computing}}).

## Why it is deployed in hybrid mode {#hybrid}

Hybrid encryption runs a classical key exchange and a post-quantum one together and derives the encryption key from both. The data stays confidential as long as either of the two is unbroken. That covers two risks at once: a future quantum computer, which breaks the classical half, and a flaw found in the newer post-quantum algorithms, which have had fewer years of analysis.

This is how post-quantum encryption is being rolled out in practice. TLS 1.3 in the major browsers combines X25519 with ML-KEM-768, and Signal ([PQXDH](https://signal.org/docs/specifications/pqxdh/)) and iMessage ([PQ3](https://security.apple.com/blog/imessage-pq3/)) combine an elliptic-curve exchange with a post-quantum one in the same way. NIST's transition plan accommodates hybrid techniques, and notes that they add complexity and are expected to be a temporary step towards using post-quantum algorithms alone.

## How to use post-quantum encryption in Node.js {#node}

[pqc-vault]({{page:index}}) is an open-source library for Node.js, the browser, Python, Java and Rust that does hybrid post-quantum encryption in one call: X25519 and ML-KEM-768 for the key, AES-256-GCM for the data.

```bash
npm install pqc-vault
```

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

const sealed = await seal(Buffer.from("medical record 4711"), publicKey);
const recovered = await open(sealed, secretKey);

console.log(recovered.toString()); // medical record 4711
```

The cryptography underneath comes from libcrux, a formally verified implementation of ML-KEM and ML-DSA. In Rust the same functions are in the `pqc-vault` crate (`cargo add pqc-vault`). Installation, the full API and signatures are in the [pqc-vault documentation]({{page:index}}).

## Frequently asked questions {#faq}

### Is post-quantum encryption the same as quantum encryption?

No. Post-quantum encryption is ordinary software that resists attacks from quantum computers. Quantum encryption usually means quantum key distribution, which uses quantum physics and dedicated optical hardware to share keys. For applications, databases and APIs, post-quantum encryption is the one that applies.

### Do I need a quantum computer to use post-quantum encryption?

No. Post-quantum algorithms run on ordinary processors, from servers to phones. "Post-quantum" describes the attacker they are designed to resist, not the machine they run on.

### Is AES-256 post-quantum?

AES-256 is considered safe against quantum computers. Grover's algorithm speeds up a key search, but against a 256-bit key it still leaves about 128 bits of security. What a quantum computer breaks is the public-key exchange that delivers the AES key, and that is the part post-quantum encryption replaces.

### Is ML-KEM the same as Kyber?

ML-KEM is the standardised form of CRYSTALS-Kyber, published by NIST as FIPS 203 in August 2024. It has small changes from the last Kyber submission, so the two do not interoperate. New systems should use ML-KEM.

### Is post-quantum encryption slower?

In computing time, ML-KEM is about as fast as elliptic curves. The cost is size: an ML-KEM-768 public key is 1184 bytes and its ciphertext 1088 bytes, where X25519 needs 32 bytes for each. For data at rest and for most protocols that is a small overhead.

### When will quantum computers break RSA?

Nobody knows. No machine built so far can do it, and it needs a large quantum computer with error correction. Because of harvest now, decrypt later, data with a long life is at risk before that day, which is why standards bodies recommend migrating now.

## Sources {#sources}

- NIST, [Post-Quantum Cryptography project](https://csrc.nist.gov/projects/post-quantum-cryptography)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- NIST, [IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- CISA, NSA and NIST, [Quantum-Readiness: Migration to Post-Quantum Cryptography](https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography)
- IETF, [Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
