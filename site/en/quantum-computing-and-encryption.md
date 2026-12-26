---
key: quantum-computing
slug: quantum-computing-and-encryption
headline: Quantum computing and encryption: what a quantum computer can and cannot break
title: Quantum computing and encryption: what breaks and what holds
description: Shor's algorithm breaks RSA and elliptic curves, Grover's only weakens symmetric keys, AES-256 holds. What quantum computing means for your encryption today.
tagline: Which encryption a quantum computer breaks, which it does not, how far away that is, and what to change today.
about: Quantum computing | https://en.wikipedia.org/wiki/Quantum_computing
---

## What is quantum computing? {#what}

Quantum computing is computing with qubits instead of bits. A qubit can be in a combination of 0 and 1 at the same time, and several qubits can be linked so that they behave as one system. For a small number of problems, this allows algorithms that need far fewer steps than any algorithm known for an ordinary computer.

A quantum computer is not a faster computer in general. For most tasks it offers no advantage. One of the few problems where it does is the one that most of today's public-key cryptography depends on.

## Why quantum computing threatens encryption {#threat}

Two quantum algorithms matter for cryptography:

- **Shor's algorithm** (1994) finds the prime factors of a number and solves discrete logarithms efficiently. The security of RSA, Diffie-Hellman and elliptic curves rests on those two problems being hard, so a large enough quantum computer breaks all three.
- **Grover's algorithm** (1996) speeds up searching through all possible keys, but only quadratically. It halves the effective strength of a symmetric key: a 256-bit key keeps about 128 bits of security, which is still out of reach.

The result is uneven. The algorithms that agree on keys and sign are broken outright. The algorithms that encrypt the data and compute hashes are only weakened, and long keys make up for it.

## What a quantum computer breaks {#breaks}

| Algorithm | Used for | Against a quantum computer |
| --- | --- | --- |
| RSA | Key exchange, signatures, certificates | Broken by Shor's algorithm |
| Diffie-Hellman | Key exchange | Broken by Shor's algorithm |
| Elliptic curves (ECDH, ECDSA, X25519, Ed25519) | Key exchange, signatures | Broken by Shor's algorithm |
| AES-128 | Encrypting data | Weakened by Grover's algorithm |
| AES-256 | Encrypting data | Holds, with about 128 bits of security |
| SHA-256, SHA-3 | Hashing | Hold |
| ML-KEM, ML-DSA, SLH-DSA | Key agreement, signatures | No quantum attack is known |

## How close are quantum computers to breaking encryption? {#when}

No quantum computer built so far can break RSA-2048 or the elliptic curves in use. That takes a large machine with error correction, often called a cryptographically relevant quantum computer. Published estimates of its size have fallen over the years; a 2025 estimate puts factoring a 2048-bit RSA key at under a million noisy qubits. No existing machine is close to that in size and error rate.

![Two published estimates of the qubits needed to factor RSA-2048 with Shor's algorithm.](figure:shor-estimates)

Nobody can give a reliable date. Standards bodies plan as if it could happen within the useful life of today's data: NIST's transition plan deprecates the quantum-vulnerable public-key algorithms after 2030 and disallows them under its standards after 2035.

## Harvest now, decrypt later {#hndl}

Harvest now, decrypt later is the attack that makes the date matter less. Someone records encrypted traffic or copies encrypted files today, keeps them, and decrypts them once a quantum computer can break the key exchange that protected them. Nothing in the recorded data can be fixed afterwards.

The data at risk is the data that must stay secret for a long time: personal and medical records, financial records, identity documents, trade secrets, government files. For that data, the moment to change the key exchange is before it is sent or stored, which means now.

## What to do today {#today}

- **Keep AES-256** for the data itself. It does not need replacing.
- **Change the key exchange first.** Replace or combine RSA and elliptic-curve key exchange with ML-KEM, the post-quantum standard (FIPS 203). This is what stops harvest now, decrypt later.
- **Use hybrid mode.** Combining a classical exchange with ML-KEM keeps the data safe if either one holds.
- **Plan the signatures.** A signature cannot be forged retroactively, so this is less urgent than encryption, but keys and certificates that must be trusted for many years should move to ML-DSA (FIPS 204).
- **Use a vetted implementation.** Do not write these algorithms yourself.

In Node.js, Python, Java and Rust, [pqc-vault]({{page:index}}) does the hybrid construction in one call, for encryption and for signatures:

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault";

const { publicKey, secretKey } = await generateSigningKeypair();

const contract = Buffer.from("contract 2026-0042, valid until 2046");
const signature = await sign(contract, secretKey); // Ed25519 + ML-DSA-65

console.log(await verify(contract, signature, publicKey)); // true
```

More on the algorithms and on encrypting data is in [Post-quantum encryption]({{page:post-quantum-encryption}}).

## Frequently asked questions {#faq}

### Can a quantum computer break AES-256?

No attack is known that would. Grover's algorithm reduces the work of a key search to about the square root, which leaves AES-256 with about 128 bits of security. That is considered safe, and it is why AES-256 remains the recommended cipher for data.

### Can a quantum computer break RSA?

Yes, in principle. Shor's algorithm factors the number an RSA key is built from, and with it the private key can be computed from the public key. No quantum computer built so far is large enough to do it for the key sizes in use.

### What is Shor's algorithm?

Shor's algorithm is a quantum algorithm, published by Peter Shor in 1994, that factors integers and computes discrete logarithms in polynomial time. Those are the hard problems behind RSA, Diffie-Hellman and elliptic-curve cryptography, so it breaks all three on a large enough quantum computer.

### What is a qubit?

A qubit is the unit of information of a quantum computer. Unlike a bit, which is 0 or 1, a qubit can be in a combination of both until it is measured. Useful quantum computers need many qubits with low error rates, which is the main engineering difficulty.

### What is Q-Day?

Q-Day is the informal name for the day a quantum computer becomes able to break the public-key cryptography in use today. Its date is unknown. Data recorded before Q-Day and protected only by classical key exchange can be decrypted after it.

### Can quantum computers break Bitcoin?

Bitcoin's signatures use elliptic curves, which Shor's algorithm breaks, so a large enough quantum computer could forge them. Its hashing is only weakened by Grover's algorithm. No existing machine can do either, and moving a blockchain to post-quantum signatures is an open engineering problem.

## Sources {#sources}

- Peter Shor, [Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer](https://arxiv.org/abs/quant-ph/9508027)
- Lov Grover, [A fast quantum mechanical algorithm for database search](https://arxiv.org/abs/quant-ph/9605043)
- Craig Gidney, [How to factor 2048 bit RSA integers with less than a million noisy qubits](https://arxiv.org/abs/2505.15917)
- NIST, [IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- CISA, NSA and NIST, [Quantum-Readiness: Migration to Post-Quantum Cryptography](https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography)
