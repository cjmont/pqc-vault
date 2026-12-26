---
key: quantum-vs-post-quantum
slug: quantum-encryption-vs-post-quantum-encryption
headline: Quantum encryption vs post-quantum encryption: the difference, and which one you need
title: Quantum encryption vs post-quantum encryption: the difference
description: Quantum encryption (QKD) shares keys with quantum physics and dedicated hardware. Post-quantum encryption is software that resists quantum attacks.
tagline: Two things with similar names. One needs special hardware, the other is a software update.
about: Quantum key distribution | https://en.wikipedia.org/wiki/Quantum_key_distribution
---

## The short answer {#short}

Quantum encryption usually means quantum key distribution (QKD): two sites share a secret key by exchanging quantum states of light over an optical fibre or a satellite link. Post-quantum encryption is ordinary software, built on mathematical problems that quantum computers are not known to solve, and it runs on the computers and networks that already exist.

People often say "quantum encryption" when they mean encryption that is safe against quantum computers. If you are protecting an application, a database, an API or stored files, that is post-quantum encryption.

## Quantum encryption and post-quantum encryption compared {#compare}

| | Quantum encryption (QKD) | Post-quantum encryption |
| --- | --- | --- |
| What it is | Sharing keys by means of quantum physics | Algorithms that resist quantum attacks |
| What it needs | Dedicated optical hardware and links | A software update |
| Works over the internet | No. Point-to-point links of limited distance | Yes |
| Proves who you are talking to | No. It needs another mechanism for that | Yes, with signatures such as ML-DSA |
| Standards | ETSI and ITU specifications | NIST FIPS 203, 204 and 205 |
| Security rests on | Physics, and devices that behave as modelled | Hard mathematical problems |
| Typical use | Links between a few fixed sites | Web, apps, messaging, stored data |

## What quantum encryption is {#qkd}

Quantum key distribution sends the bits of a key as quantum states, usually of single photons. Measuring a quantum state disturbs it, so someone listening on the line leaves a trace that the two ends can detect. The first protocol, BB84, was published by Charles Bennett and Gilles Brassard in 1984.

QKD only distributes keys; the data is then encrypted with a normal cipher such as AES. It has practical limits: it needs its own hardware at both ends, it works over limited distances unless trusted relay stations are added, it does not by itself confirm who is at the other end, and real devices have had weaknesses that the theory does not cover.

## What post-quantum encryption is {#pqc}

Post-quantum encryption replaces the public-key algorithms a quantum computer would break (RSA, Diffie-Hellman, elliptic curves) with algorithms it is not known to break. NIST standardised the first of them in 2024: ML-KEM for agreeing on keys, and ML-DSA and SLH-DSA for signatures. They run on ordinary processors.

The full explanation is in [Post-quantum encryption]({{page:post-quantum-encryption}}), and what a quantum computer breaks is in [Quantum computing and encryption]({{page:quantum-computing}}).

## Which one do you need? {#which}

For software and for anything that travels over the internet, post-quantum encryption. It is the only one of the two that can be deployed as an update, that works between any two parties, and that also covers authentication.

Security agencies say the same. The NSA in the United States and the NCSC in the United Kingdom recommend post-quantum cryptography as the way to prepare for quantum computers, and do not recommend relying on QKD for that purpose. QKD has a place on dedicated links between fixed sites, alongside post-quantum cryptography and not instead of it.

## Using post-quantum encryption today {#use}

[pqc-vault]({{page:index}}) is an open-source library for Node.js, the browser, Python, Java and Rust. It combines a classical and a post-quantum key exchange (X25519 and ML-KEM-768) and encrypts the data with AES-256-GCM:

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

const sealed = await seal(Buffer.from("passport scan, page 1"), publicKey);
const recovered = await open(sealed, secretKey);

console.log(recovered.toString()); // passport scan, page 1
```

Install it with `npm install pqc-vault` or `cargo add pqc-vault`. The rest is in the [pqc-vault documentation]({{page:index}}).

## Frequently asked questions {#faq}

### Is quantum encryption unbreakable?

No practical system is. The physics behind quantum key distribution gives a strong guarantee for the key exchange in theory, but real devices have had flaws that attackers could use, and QKD does not confirm the identity of the other party by itself.

### Is quantum cryptography the same as post-quantum cryptography?

No. Quantum cryptography uses quantum physics, and in practice means quantum key distribution with dedicated hardware. Post-quantum cryptography is classical software designed to resist attacks from quantum computers. The names are similar; the technologies are not.

### Does post-quantum encryption use a quantum computer?

No. It runs on ordinary computers and phones. The name describes the attacker it is designed for, an attacker who has a quantum computer.

### What is quantum-safe or quantum-resistant encryption?

They are other names for post-quantum encryption: encryption for which no efficient quantum attack is known. NIST's ML-KEM (FIPS 203) is the standard algorithm for agreeing on keys in that category.

### Can quantum key distribution and post-quantum encryption be used together?

Yes. Some networks use both, with QKD on a dedicated link and post-quantum algorithms everywhere else. For most applications post-quantum encryption alone is what is deployed, because it needs no special hardware.

## Sources {#sources}

- NCSC (United Kingdom), [Quantum security technologies](https://www.ncsc.gov.uk/whitepaper/quantum-security-technologies)
- NCSC (United Kingdom), [Next steps in preparing for post-quantum cryptography](https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography)
- NIST, [Post-Quantum Cryptography project](https://csrc.nist.gov/projects/post-quantum-cryptography)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
