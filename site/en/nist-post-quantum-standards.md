---
key: nist-standards
slug: nist-post-quantum-standards
headline: NIST post-quantum standards: FIPS 203, FIPS 204 and FIPS 205 explained
title: NIST post-quantum standards: FIPS 203, 204 and 205 explained
description: The three NIST post-quantum standards in plain terms: ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205), with key sizes, security levels and deadlines.
tagline: What each standard is for, how big its keys are, what the security categories mean and which deadlines apply.
about: NIST Post-Quantum Cryptography Standardization | https://en.wikipedia.org/wiki/NIST_Post-Quantum_Cryptography_Standardization
---

## What are the NIST post-quantum standards? {#what}

The NIST post-quantum standards are the public-key algorithms that the United States National Institute of Standards and Technology selected to replace RSA, Diffie-Hellman and elliptic curves, which a large quantum computer would break. The first three were published as Federal Information Processing Standards (FIPS) on 13 August 2024, after a public competition that started in 2016.

| Standard | Algorithm | Known before as | Used for | Built on |
| --- | --- | --- | --- | --- |
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM | CRYSTALS-Kyber | Agreeing on an encryption key | Lattices |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA | CRYSTALS-Dilithium | Digital signatures | Lattices |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA | SPHINCS+ | Digital signatures | Hash functions |

The same algorithms are in use far beyond the United States. Browsers, SSH and messaging apps already rely on ML-KEM for the keys of their connections.

## Parameter sets and sizes {#sizes}

Each standard defines several parameter sets. A higher number means more security and larger keys.

| Parameter set | Security category | Public key | Secret key | Ciphertext or signature |
| --- | --- | --- | --- | --- |
| ML-KEM-512 | 1 | 800 bytes | 1632 bytes | 768 bytes |
| ML-KEM-768 | 3 | 1184 bytes | 2400 bytes | 1088 bytes |
| ML-KEM-1024 | 5 | 1568 bytes | 3168 bytes | 1568 bytes |
| ML-DSA-44 | 2 | 1312 bytes | 2560 bytes | 2420 bytes |
| ML-DSA-65 | 3 | 1952 bytes | 4032 bytes | 3309 bytes |
| ML-DSA-87 | 5 | 2592 bytes | 4896 bytes | 4627 bytes |

For comparison, an X25519 public key is 32 bytes and an Ed25519 signature is 64 bytes. SLH-DSA has small keys (32 to 64 bytes) but large signatures, from 7856 to 49856 bytes, which is why it is used mostly where signatures are made rarely, such as firmware.

NIST recommends ML-KEM-768 as the default parameter set for key establishment.

## What the security categories mean {#categories}

NIST rates each parameter set by comparing the work needed to break it with the work needed to break a well-known symmetric primitive:

- **Category 1:** at least as hard to break as AES-128.
- **Category 2:** at least as hard as finding a collision in SHA-256.
- **Category 3:** at least as hard to break as AES-192.
- **Category 4:** at least as hard as finding a collision in SHA-384.
- **Category 5:** at least as hard to break as AES-256.

The comparison is meant to hold against ordinary computers and against quantum computers.

## What comes next {#next}

NIST has selected two more algorithms, and both standards were still in development when its transition report was published in October 2026. The first is a signature scheme derived from Falcon, with smaller signatures than ML-DSA. The second is HQC, a key-encapsulation mechanism chosen in March 2025 that is built on error-correcting codes instead of lattices. HQC is a backup in case a weakness is found in ML-KEM, not a replacement for it.

## The deadlines {#deadlines}

NIST's transition plan, IR 8547, became final in October 2026. It deprecates the quantum-vulnerable public-key algorithms after 2030 and disallows them under NIST standards after 2035. United States federal agencies must move their high-value and high-impact systems to post-quantum key establishment by 31 December 2030 and to post-quantum signatures by 31 December 2031. How to plan a whole migration is in [Migrating to post-quantum cryptography]({{page:migration}}).

![Post-quantum migration deadlines of NIST, the UK NCSC and the European Union, from 2024 to 2035.](figure:migration-deadlines)

## Using the standards from code {#use}

[pqc-vault]({{page:index}}) uses the category 3 parameter sets, ML-KEM-768 and ML-DSA-65, each one combined with a classical algorithm. The sizes of its keys show it: an encryption public key is the 1184 bytes of ML-KEM-768 plus a 32-byte X25519 key and a 6-byte header.

```js
import { generateKeypair, generateSigningKeypair } from "pqc-vault";

const encryption = await generateKeypair();
console.log(encryption.publicKey.length); // 1222 = 6 + 32 (X25519) + 1184 (ML-KEM-768)

const signing = await generateSigningKeypair();
console.log(signing.publicKey.length); // 1990 = 6 + 32 (Ed25519) + 1952 (ML-DSA-65)
```

## Frequently asked questions {#faq}

### What is FIPS 203?

FIPS 203 is the NIST standard that specifies ML-KEM, a key-encapsulation mechanism derived from CRYSTALS-Kyber. Two parties use it to agree on a secret key over a public channel, and no quantum attack is known against it. More in [ML-KEM explained]({{page:ml-kem}}).

### What is FIPS 204?

FIPS 204 specifies ML-DSA, a digital signature algorithm derived from CRYSTALS-Dilithium. It is the general-purpose post-quantum replacement for RSA and elliptic-curve signatures. More in [Post-quantum digital signatures]({{page:ml-dsa}}).

### What is FIPS 205?

FIPS 205 specifies SLH-DSA, a signature algorithm derived from SPHINCS+ whose security rests only on hash functions. Its signatures are much larger than those of ML-DSA, so it serves as a conservative alternative where few signatures are made.

### Which parameter set should I use?

ML-KEM-768 for key establishment and ML-DSA-65 for signatures are the common choice. NIST recommends ML-KEM-768 as the default, and both sit at security category 3.

### Are the NIST standards only for the United States?

No. They are public and free to implement, and they are what browsers, SSH, messaging apps and most cryptographic libraries have adopted. Agencies in other countries publish their own guidance, and most of it accepts these algorithms.

## Sources {#sources}

- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- NIST, [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- NIST, [FIPS 205: Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final)
- NIST, [IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- NIST, [NIST Releases First 3 Finalized Post-Quantum Encryption Standards](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards)
- NIST, [NIST Selects HQC as Fifth Algorithm for Post-Quantum Encryption](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption)
