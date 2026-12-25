---
key: aes-256-quantum
slug: is-aes-256-quantum-safe
headline: Is AES-256 quantum-safe? Symmetric encryption, hashes and Grover's algorithm
title: Is AES-256 quantum-safe? AES and Grover's algorithm
description: AES-256 is considered safe against quantum computers. What Grover's algorithm does to symmetric keys, and why the weak point is how the AES key is delivered.
tagline: What a quantum computer does to AES and to hash functions, and where the real weakness of an AES-encrypted system is.
about: Advanced Encryption Standard | https://en.wikipedia.org/wiki/Advanced_Encryption_Standard
---

## The short answer {#answer}

Yes. AES-256 is considered safe against quantum computers. The best known quantum attack, Grover's algorithm, reduces the work of finding a 256-bit key from 2 to the power of 256 operations to about 2 to the power of 128, which is still far beyond reach.

What a quantum computer breaks is the public-key step that delivers the AES key: RSA, Diffie-Hellman and elliptic curves. An AES-256 key agreed with one of those is only as safe as that exchange.

## What Grover's algorithm does {#grover}

Grover's algorithm, published by Lov Grover in 1996, searches through N possibilities in about the square root of N steps. Applied to a cipher, it finds a key of n bits in about 2 to the power of n/2 quantum evaluations of the cipher, where an ordinary computer needs about 2 to the power of n.

On paper that halves the effective key length. In practice the attack is worse for the attacker than the number suggests:

- **It does not parallelise well.** Splitting the search across many quantum computers gains much less than it does for a classical search.
- **Each step is expensive.** Every one of those steps is a full AES computation on error-corrected qubits, and the steps run one after another for the whole attack.
- **NIST expects little from it.** NIST's guidance is that Grover's algorithm will quite likely provide little or no advantage in attacking AES.

![Security of AES-128, AES-192 and AES-256 in bits, against a classical computer and against Grover's algorithm.](figure:grover-security)

## Symmetric algorithms against a quantum computer {#table}

| Algorithm | Key or output size | Against Grover's algorithm, on paper | Verdict |
| --- | --- | --- | --- |
| AES-128 | 128-bit key | About 64 bits | Still accepted by NIST. AES-256 gives a wider margin |
| AES-192 | 192-bit key | About 96 bits | Holds |
| AES-256 | 256-bit key | About 128 bits | Holds |
| ChaCha20 | 256-bit key | About 128 bits | Holds |
| SHA-256 | 256-bit output | About 128 bits against preimages | Holds |
| SHA-384, SHA-512, SHA-3 | 256-bit output or more | 128 bits or more against preimages | Hold |
| HMAC-SHA256, HKDF-SHA256 | 256-bit keys | About 128 bits | Hold |

## Where the real weakness is {#weakness}

Data is almost never protected by AES alone. Something delivers or protects the AES key, and that is usually a public-key algorithm:

- **In a connection**, the AES key comes from a key exchange such as ECDH. Break the exchange and the key is known.
- **In stored data**, the AES key is often wrapped with an RSA or elliptic-curve public key, in a key management system or in the file itself.
- **In a backup or an export**, the same wrapped key travels with the data.

A quantum computer attacks that step with Shor's algorithm and never touches AES. That is also what makes [harvest now, decrypt later]({{page:harvest-now-decrypt-later}}) work.

## What to do {#do}

- **Keep AES-256** for the data. It does not need replacing.
- **Prefer 256-bit keys** over 128-bit keys for data that must stay secret for many years.
- **Replace the key exchange or the key wrapping** with ML-KEM, or with a hybrid of ML-KEM and X25519.
- **Use an authenticated mode** such as AES-256-GCM, so that modified data is rejected.

## AES-256 with a post-quantum key exchange {#use}

[pqc-vault]({{page:index}}) encrypts the data with AES-256-GCM and agrees the key with X25519 and ML-KEM-768 together, so the key is not exposed by breaking an elliptic curve.

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

// A fresh AES-256-GCM key is derived for every message.
const first = await seal(Buffer.from("statement 2026-12"), publicKey);
const second = await seal(Buffer.from("statement 2026-12"), publicKey);
console.log(first.equals(second)); // false

console.log((await open(first, secretKey)).toString()); // statement 2026-12
```

## Frequently asked questions {#faq}

### Can a quantum computer break AES-256?

No attack is known that would. Grover's algorithm leaves AES-256 with about 128 bits of security, which is considered safe, and the attack is harder to run than that number suggests.

### Is AES-128 quantum-safe?

NIST continues to accept AES-128 and expects Grover's algorithm to give little or no practical advantage against it. Its margin is smaller, so AES-256 is the usual recommendation for data that must stay secret for a long time.

### Do I need to replace AES with a post-quantum cipher?

No. There is no post-quantum replacement for AES because none is needed. Post-quantum cryptography replaces public-key algorithms: key exchange and signatures.

### Are SHA-256 and SHA-3 quantum-safe?

Yes. Hash functions lose some strength on paper to Grover's algorithm, but SHA-256, SHA-384, SHA-512 and SHA-3 keep a comfortable margin, and NIST has not asked for them to be replaced.

### If AES-256 is safe, why do I need post-quantum encryption?

Because the AES key has to reach the other side, or be stored, and that step uses public-key cryptography. If it uses RSA or elliptic curves, a quantum computer recovers the AES key without attacking AES at all.

## Sources {#sources}

- Lov Grover, [A fast quantum mechanical algorithm for database search](https://arxiv.org/abs/quant-ph/9605043)
- NIST, [Post-Quantum Cryptography: frequently asked questions](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs)
- NIST, [IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- NIST, [IR 8105: Report on Post-Quantum Cryptography](https://csrc.nist.gov/pubs/ir/8105/final)
