---
key: hybrid-encryption
slug: hybrid-post-quantum-encryption
headline: Hybrid post-quantum encryption: why X25519 and ML-KEM are used together
title: Hybrid post-quantum encryption: X25519 and ML-KEM together
description: Hybrid post-quantum encryption combines a classical key exchange with ML-KEM, so data stays safe if either one holds. How it works, its uses and its cost.
tagline: One classical key exchange and one post-quantum, combined so that an attacker has to break both.
about: Hybrid cryptosystem | https://en.wikipedia.org/wiki/Hybrid_cryptosystem
---

## What is hybrid post-quantum encryption? {#what}

Hybrid post-quantum encryption runs two key exchanges for the same message, one classical (usually X25519) and one post-quantum (usually ML-KEM-768), and derives the encryption key from both results. The data stays confidential as long as at least one of the two is unbroken.

It covers two risks at once. If a future quantum computer breaks the classical half, the post-quantum half still protects the data. If a flaw is discovered in the newer post-quantum algorithm, or in an implementation of it, the classical half still protects the data.

## Two meanings of "hybrid" {#meanings}

The word is used for two different things, and a system can be both:

- **Public-key plus symmetric.** A public-key algorithm delivers a key, and a symmetric cipher such as AES encrypts the data with it. Almost all encryption works this way.
- **Classical plus post-quantum.** Two public-key algorithms, one of each kind, deliver the key together. This is what "hybrid" means in post-quantum cryptography, and what this page is about.

## How the combination works {#how}

For each message, the sender does four things:

- **Classical exchange.** It generates an ephemeral X25519 key pair and computes a shared secret with the recipient's X25519 public key.
- **Post-quantum encapsulation.** It runs ML-KEM against the recipient's ML-KEM public key, which gives a ciphertext and a second shared secret.
- **Key derivation.** It feeds both shared secrets into a key derivation function such as HKDF.
- **Encryption.** It encrypts the data with the derived key and an authenticated cipher such as AES-256-GCM.

How the two secrets are combined matters. Careful combiners, such as X-Wing, also mix public values of the exchange into the derivation, which ties the key to this exchange and to this recipient.

![How pqc-vault combines X25519 and ML-KEM-768 into one AES-256-GCM key.](figure:hybrid-key)

## Where it is used {#where}

| Where | Combination | Status |
| --- | --- | --- |
| TLS 1.3 | X25519 + ML-KEM-768 (X25519MLKEM768) | Supported by the major browsers |
| OpenSSH | X25519 + ML-KEM-768 (mlkem768x25519-sha256) | Default key exchange since OpenSSH 10.0 (April 2025) |
| Signal | Elliptic curve + post-quantum KEM (PQXDH) | Deployed since 2023 |
| iMessage | Elliptic curve + post-quantum KEM (PQ3) | Deployed since 2024 |

## What it costs {#cost}

Mostly bytes. X25519 adds 32 bytes to a message and ML-KEM-768 adds a ciphertext of 1088 bytes. The public key also grows, to a little over 1.2 kB. Computing time is small: both operations take well under a millisecond on current processors.

For data at rest and for most protocols this overhead is negligible. It matters most where many small messages are exchanged, or where a handshake no longer fits in one network packet.

![The bytes of a message sealed by pqc-vault. The fixed overhead is 1155 bytes.](figure:sealed-message)

## What the standards bodies say {#positions}

NIST's transition plan accommodates hybrid techniques, and notes that they add complexity and are expected to be a temporary step before using post-quantum algorithms alone. The NCSC in the United Kingdom also recommends treating a hybrid scheme as an interim measure. Both see hybrid as a reasonable way to start, not as the end state.

## Hybrid encryption in Node.js {#use}

[pqc-vault]({{page:index}}) does this construction in one call, with X25519, ML-KEM-768, HKDF-SHA256 and AES-256-GCM, and binds the key to the recipient's public key. Associated data ties a sealed message to its place, so it cannot be moved to another record.

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();
const aad = Buffer.from("customers/842/iban");

const sealed = await seal(Buffer.from("ES9121000418450200051332"), publicKey, { aad });
console.log((await open(sealed, secretKey, { aad })).toString()); // ES9121000418450200051332
```

## Frequently asked questions {#faq}

### Is hybrid encryption weaker than post-quantum encryption alone?

No. With a sound combiner, a hybrid is at least as strong as the stronger of its two parts. The cost is extra bytes and a more complex implementation, not less security.

### Why not use ML-KEM alone?

ML-KEM has had fewer years of analysis and of implementation experience than elliptic curves. Combining it with X25519 means that a surprise in either one does not expose the data. Several national agencies recommend or require the hybrid approach during the transition.

### Will hybrid mode be needed forever?

Probably not. NIST expects hybrid solutions to be temporary, leading to a later move to post-quantum algorithms alone once confidence in them has grown.

### Does hybrid encryption protect against harvest now, decrypt later?

Yes. Recorded traffic can only be decrypted later if both halves are broken, and no quantum attack is known against the ML-KEM half. More in [Harvest now, decrypt later]({{page:harvest-now-decrypt-later}}).

### What is X25519MLKEM768?

It is the name of the hybrid key exchange used in TLS 1.3: an X25519 exchange and an ML-KEM-768 encapsulation run side by side, and both results feed the TLS key schedule.

## Sources {#sources}

- IETF, [Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
- IETF, [X-Wing: general-purpose hybrid post-quantum KEM](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)
- OpenSSH, [Post-Quantum Cryptography](https://www.openssh.com/pq.html)
- Signal, [The PQXDH key agreement protocol](https://signal.org/docs/specifications/pqxdh/)
- Apple, [iMessage with PQ3](https://security.apple.com/blog/imessage-pq3/)
- NIST, [IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- NCSC (United Kingdom), [Next steps in preparing for post-quantum cryptography](https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography)
