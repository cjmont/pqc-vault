---
key: harvest-now-decrypt-later
slug: harvest-now-decrypt-later
headline: Harvest now, decrypt later: the quantum threat to data you send today
title: Harvest now, decrypt later: what it is and how to defend
description: Harvest now, decrypt later means recording encrypted data today to decrypt it once a quantum computer exists. Which data is at risk, Mosca's rule and how to defend.
tagline: Why encrypted data recorded today can be read years from now, which data that matters for, and what stops it.
about: Harvest now, decrypt later | https://en.wikipedia.org/wiki/Harvest_now,_decrypt_later
---

## What is harvest now, decrypt later? {#what}

Harvest now, decrypt later is an attack in two steps separated by years. Today, an attacker records encrypted traffic or copies encrypted files that they cannot read. Later, once a quantum computer can break the key exchange that protected them, they decrypt what they kept. It is also called store now, decrypt later, and retrospective decryption.

The attack needs no quantum computer today, only storage. That makes it the main reason to adopt post-quantum encryption before quantum computers can break anything.

## How the attack works {#how}

- **Record.** The attacker captures a connection, including the handshake in which both sides agree on a key with RSA or an elliptic curve.
- **Keep.** The recording is stored. Storage is cheap, and the attacker only needs to keep what looks valuable.
- **Break the key exchange.** With a large quantum computer, Shor's algorithm recovers the session key from the recorded handshake.
- **Decrypt.** With the session key, the recorded data is decrypted, even though the symmetric cipher, such as AES-256, was never broken.

Nothing can be done afterwards. Data that was sent under a classical key exchange stays exposed for as long as someone holds a copy.

![The same recorded traffic under a classical and under a hybrid key agreement, before and after a large quantum computer exists.](figure:harvest-timeline)

## Which data is at risk {#data}

The risk depends on how long the data must stay secret:

| Data | How long it must stay secret | Risk |
| --- | --- | --- |
| Session tokens, one-time codes | Minutes to days | Low |
| Payment card numbers | A few years | Moderate |
| Personal and identity documents | Decades | High |
| Medical and genetic records | A lifetime | High |
| Trade secrets, source code, designs | Years to decades | High |
| Government and legal files | Decades | High |

## Mosca's rule {#mosca}

Michele Mosca put the question in one inequality. Let X be the number of years the data must stay secret, Y the number of years it takes to migrate your systems, and Z the number of years until a quantum computer can break today's public-key cryptography. If X plus Y is greater than Z, the data is already at risk.

Nobody knows Z. X and Y are known to you, and for long-lived data their sum is often more than ten years.

![Mosca's inequality: data is exposed when its secrecy lifetime plus the migration time is longer than the time until a quantum computer.](figure:mosca)

## What it does not affect {#limits}

- **Signatures and authentication.** A signature cannot be forged retroactively, so a login or a signature checked today is not undone later. Signing keys that must be trusted for many years are a separate concern.
- **Symmetric encryption with keys that never travelled.** Data encrypted with AES-256 under a key that was never sent or wrapped with a public-key algorithm is not exposed by this attack.

The second point has a catch. Most stored data is encrypted with a key that is itself wrapped with RSA or an elliptic curve. If the wrapped key is copied along with the data, the attack applies.

## How to defend {#defend}

- **Use post-quantum key exchange now.** For connections, enable the hybrid X25519 and ML-KEM-768 exchange in TLS 1.3 and SSH. It protects everything sent from that day on.
- **Protect stored data the same way.** Encrypt long-lived records to a post-quantum or hybrid public key, and wrap the keys of existing data again.
- **Start with the longest-lived data.** Order the work by how long each kind of data must stay secret.
- **Keep less.** Data that is not stored or sent cannot be harvested.

## Sealing a long-lived record {#use}

[pqc-vault]({{page:index}}) encrypts to a hybrid public key, X25519 plus ML-KEM-768, so a copy made today cannot be opened by breaking the elliptic curve alone.

```js
import { generateKeypair, seal, open } from "pqc-vault";

// The vault keeps the secret key. Application servers hold only the public key.
const { publicKey, secretKey } = await generateKeypair();

const record = Buffer.from(JSON.stringify({ patient: "p_1907", diagnosis: "J45.909" }));
const sealed = await seal(record, publicKey, { aad: Buffer.from("patients/p_1907") });

const opened = await open(sealed, secretKey, { aad: Buffer.from("patients/p_1907") });
console.log(JSON.parse(opened.toString()).patient); // p_1907
```

## Frequently asked questions {#faq}

### Is harvest now, decrypt later happening today?

It cannot be observed directly, because recording traffic leaves no trace. Security agencies treat it as a present threat: NIST, CISA and the NSA name it as a reason to migrate now, and OpenSSH warns about it when a connection does not use a post-quantum key exchange.

### Does AES-256 protect against harvest now, decrypt later?

Only if the key was not delivered with a quantum-vulnerable algorithm. AES-256 itself holds, but the attack goes after the key exchange or the key wrapping, and reads the AES key from there.

### Is data I sent last year already exposed?

If it was recorded and it travelled under a classical key exchange, it can be decrypted once a quantum computer exists. That cannot be changed. What can be changed is how data is protected from now on.

### Does TLS 1.3 protect against it?

Only with a post-quantum or hybrid key exchange. TLS 1.3 with X25519 alone gives forward secrecy against today's attackers, but a recorded handshake can still be broken by a quantum computer. With X25519MLKEM768 that is no longer enough for the attacker.

### When should I act?

Now, for data that must stay secret for many years. The defence only protects data sent or stored after it is in place.

## Sources {#sources}

- NIST, [IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- CISA, NSA and NIST, [Quantum-Readiness: Migration to Post-Quantum Cryptography](https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography)
- OpenSSH, [Post-Quantum Cryptography](https://www.openssh.com/pq.html)
- Michele Mosca, [Cybersecurity in an era with quantum computers: will we be ready?](https://eprint.iacr.org/2015/1075)
