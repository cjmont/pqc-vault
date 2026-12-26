---
key: migration
slug: post-quantum-migration
headline: Migrating to post-quantum cryptography: deadlines and a practical checklist
title: Post-quantum migration: deadlines and a practical checklist
description: How to migrate to post-quantum cryptography: the deadlines set by NIST, the UK NCSC and the EU, what to change first, and a step-by-step checklist for software teams.
tagline: The dates that apply, what to change first, and the steps a software team can start on this quarter.
about: Post-quantum cryptography | https://en.wikipedia.org/wiki/Post-quantum_cryptography
---

## Why migrate now {#why}

Migrating to post-quantum cryptography means replacing RSA, Diffie-Hellman and elliptic curves with algorithms that a quantum computer is not known to break. No such computer exists yet, but two things make the work current. Encrypted data recorded today can be decrypted later, and finding and replacing every use of public-key cryptography in a system takes years.

## The deadlines {#deadlines}

| Who | Date | What |
| --- | --- | --- |
| NIST, United States | After 2030 | Quantum-vulnerable public-key algorithms are deprecated |
| NIST, United States | After 2035 | They are disallowed under NIST standards |
| United States federal agencies | 31 December 2030 | Post-quantum key establishment in high-value and high-impact systems |
| United States federal agencies | 31 December 2031 | Post-quantum signatures in those systems |
| NCSC, United Kingdom | 2028 | Discovery done and a migration plan in place |
| NCSC, United Kingdom | 2031 | Highest-priority migrations carried out |
| NCSC, United Kingdom | 2035 | Migration complete |
| European Union roadmap | End of 2026 | Every member state has started the transition |
| European Union roadmap | End of 2030 | High-risk use cases are protected |

These dates bind governments and their suppliers first. Other organisations inherit them through contracts, audits and sector rules, and they are a sound reference for any plan.

![Post-quantum migration deadlines of NIST, the UK NCSC and the European Union, from 2024 to 2035.](figure:migration-deadlines)

## What to migrate first {#order}

| Priority | What | Why |
| --- | --- | --- |
| 1 | Key exchange for data that must stay secret for years | It can be recorded today and decrypted later |
| 2 | Stored data whose keys are wrapped with RSA or elliptic curves | A copy of the data and of the wrapped key is enough for a later attack |
| 3 | Long-lived signing keys: roots, firmware, code signing | They must still be trusted when quantum computers exist |
| 4 | Everything else: short-lived signatures, internal authentication | At risk only once a quantum computer exists |

## A checklist {#steps}

- **Make an inventory.** List where public-key cryptography is used: TLS, SSH, VPNs, key management, stored data, tokens, certificates, code signing, third-party services.
- **Classify the data.** For each kind of data, write down how many years it must stay secret.
- **Turn on hybrid key exchange.** Enable X25519 with ML-KEM-768 in TLS 1.3 and SSH wherever your software supports it. This is often a configuration change or an upgrade.
- **Protect stored data.** Encrypt long-lived records to a post-quantum or hybrid public key, and wrap the existing data keys again.
- **Plan the signatures.** Start with the keys that cannot be replaced easily once they are deployed.
- **Build in agility.** Record which algorithm protected each piece of data, so that the next change is a migration and not a rewrite.
- **Measure.** Keys, ciphertexts and signatures are larger. Check database columns, message size limits and handshake sizes.
- **Ask your suppliers.** Cloud providers, payment processors and vendors of hardware security modules have their own timelines, and yours depends on theirs.

## Common mistakes {#mistakes}

- **Waiting for a quantum computer to be announced.** By then, recorded data is already readable.
- **Writing the algorithms yourself.** Use vetted, tested implementations. Subtle mistakes in this code leak keys.
- **Replacing AES.** AES-256 holds. The work is in the public-key parts.
- **Dropping the classical algorithm at once.** A hybrid keeps you safe if a flaw is found in the newer algorithm.
- **Forgetting old data.** Backups and archives encrypted years ago keep their original protection until someone encrypts them again.

## Starting with stored data in Node.js {#use}

[pqc-vault]({{page:index}}) covers the stored-data step for Node.js, Python, Java and Rust: records are sealed to a hybrid public key, X25519 plus ML-KEM-768. Putting a key identifier in the associated data makes later key rotation straightforward.

```js
import { generateKeypair, seal, open } from "pqc-vault";

const keys = { "2026-12": await generateKeypair() };
const current = "2026-12";

// Seal: remember which key was used, and bind it into the message.
const row = {
  keyId: current,
  sealed: await seal(Buffer.from("IBAN ES9121000418450200051332"), keys[current].publicKey, {
    aad: Buffer.from(`customers/842/iban/${current}`),
  }),
};

// Open: pick the key by its identifier.
const opened = await open(row.sealed, keys[row.keyId].secretKey, {
  aad: Buffer.from(`customers/842/iban/${row.keyId}`),
});
console.log(opened.toString()); // IBAN ES9121000418450200051332
```

## Frequently asked questions {#faq}

### When do I have to migrate to post-quantum cryptography?

For high-value United States federal systems, by the end of 2030 for key establishment and by the end of 2031 for signatures. NIST disallows the old algorithms after 2035, the United Kingdom aims to finish by 2035, and the European Union asks for high-risk use cases to be protected by the end of 2030.

### What is a cryptographic inventory?

It is a list of every place where a system uses cryptography, with the algorithm, the key size, the library and the data it protects. It is the first step of every migration plan, because nothing can be replaced until it is found.

### What is crypto-agility?

Crypto-agility is the ability to change a cryptographic algorithm without redesigning the system. In practice it means versioned formats, algorithm identifiers stored with the data, and cryptography kept behind one interface.

### Do small companies need to migrate?

Yes, if they hold data that must stay secret for years, or sell to customers who are subject to these deadlines. Most of the work is upgrading software and turning on what it already supports.

### How long does a migration take?

Years for a large organisation, mainly because of the inventory, the suppliers and the legacy systems. A single application that stores sensitive data can protect new data in days, and that is where to begin.

## Sources {#sources}

- NIST, [IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- NCSC (United Kingdom), [Timelines for migration to post-quantum cryptography](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines)
- European Commission, [Post-quantum cryptography](https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography)
- European Commission, [A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography)
- CISA, NSA and NIST, [Quantum-Readiness: Migration to Post-Quantum Cryptography](https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography)
