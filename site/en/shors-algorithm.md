---
key: shors-algorithm
slug: shors-algorithm
headline: Shor's algorithm: how a quantum computer breaks RSA and elliptic curves
title: Shor's algorithm: how quantum computers break RSA
description: Shor's algorithm factors numbers and solves discrete logarithms on a quantum computer, which breaks RSA and elliptic curves. How it works and what resists it.
tagline: The quantum algorithm behind the threat to today's encryption: what it does, how big a machine it needs and what it cannot break.
about: Shor's algorithm | https://en.wikipedia.org/wiki/Shor%27s_algorithm
---

## What is Shor's algorithm? {#what}

Shor's algorithm is a quantum algorithm, published by Peter Shor in 1994, that finds the prime factors of a large number and computes discrete logarithms in polynomial time. No algorithm for an ordinary computer is known to do either efficiently, and the security of RSA, Diffie-Hellman and elliptic-curve cryptography depends on exactly that.

On a large enough quantum computer, the algorithm turns a public key into its private key. It is the reason post-quantum cryptography exists.

## How it works, in plain terms {#how}

Factoring a number can be turned into another problem: finding the period of a function, that is, how often it repeats. Shor's algorithm uses a quantum computer for that one step.

- **Reduce to period finding.** For the number N to factor, pick a number a and consider the sequence a, a squared, a cubed and so on, each taken modulo N. The sequence repeats with some period r.
- **Find the period with a quantum computer.** A quantum register is put in a superposition of many exponents at once, and a quantum Fourier transform makes the period show up when the register is measured.
- **Finish on an ordinary computer.** Knowing r, a short classical calculation with greatest common divisors gives the factors of N with high probability.

The same idea, applied to points on a curve instead of numbers modulo N, solves the discrete logarithm problem that elliptic curves rely on.

## What it breaks and what it does not {#breaks}

| Algorithm | Problem it rests on | Against Shor's algorithm |
| --- | --- | --- |
| RSA | Factoring | Broken |
| Diffie-Hellman, DSA | Discrete logarithm | Broken |
| ECDH, ECDSA, X25519, Ed25519 | Elliptic-curve discrete logarithm | Broken |
| AES, ChaCha20 | No structure for it to exploit | Not affected |
| SHA-2, SHA-3 | No structure for it to exploit | Not affected |
| ML-KEM, ML-DSA | Lattice problems | Not affected, and no quantum attack is known |

Symmetric ciphers and hashes are affected only by Grover's algorithm, which is far weaker. See [Is AES-256 quantum-safe?]({{page:aes-256-quantum}}).

## How big a quantum computer it needs {#resources}

Running Shor's algorithm against real keys needs a fault-tolerant quantum computer: one with enough qubits, of good enough quality, to correct its own errors for the whole computation.

- A 2019 estimate by Craig Gidney and Martin Ekerå put factoring a 2048-bit RSA key at about 20 million noisy qubits and 8 hours.
- A 2025 estimate by Craig Gidney brought it down to under a million noisy qubits and under a week.
- For elliptic curves, a 2017 estimate found that a 256-bit curve needs about 2330 logical qubits, fewer than RSA keys of similar strength.

No machine built so far is close to these numbers in size and error rate. Demonstrations on real hardware have only factored very small numbers, such as 15 and 21. The estimates keep going down, and nobody can give a reliable date.

![Two published estimates of the qubits needed to factor RSA-2048 with Shor's algorithm.](figure:shor-estimates)

## Shor's algorithm and Grover's algorithm {#grover}

| | Shor's algorithm | Grover's algorithm |
| --- | --- | --- |
| What it does | Factors numbers and solves discrete logarithms | Searches through unsorted possibilities |
| Speed-up | From practically impossible to feasible | Quadratic: the square root of the work |
| Affects | Public-key cryptography: RSA, Diffie-Hellman, elliptic curves | Symmetric ciphers and hashes |
| Remedy | Replace the algorithm | Use long keys, such as AES-256 |

## The defence {#defence}

The defence is to stop relying on factoring and discrete logarithms. ML-KEM and ML-DSA, the NIST post-quantum standards, rest on lattice problems, for which no efficient quantum algorithm is known. Because recorded traffic can be decrypted later, the key exchange should change first. More in [Harvest now, decrypt later]({{page:harvest-now-decrypt-later}}).

In Node.js, Python, Java and Rust, [pqc-vault]({{page:index}}) combines X25519 with ML-KEM-768, so breaking the elliptic curve with Shor's algorithm is not enough to read the data:

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();
const sealed = await seal(Buffer.from("account 4711, balance 1250.00"), publicKey);

console.log((await open(sealed, secretKey)).toString()); // account 4711, balance 1250.00
```

## Frequently asked questions {#faq}

### Has Shor's algorithm broken RSA?

No. The algorithm is proven to work, but no quantum computer is large and reliable enough to run it against a real key. Only tiny numbers have been factored on real hardware.

### How many qubits does it take to break RSA-2048?

The most recent estimate cited here, from 2025, is under a million noisy physical qubits running for under a week. Earlier estimates were around 20 million. These are qubits of a quality, and with an error-correction scheme, that no machine has demonstrated at that scale.

### Does Shor's algorithm break elliptic curves too?

Yes. A variant solves the elliptic-curve discrete logarithm problem, which breaks ECDH, ECDSA, X25519 and Ed25519. Elliptic-curve keys are shorter, so they need fewer qubits to break than RSA keys of comparable strength.

### Does making RSA keys longer help?

Not in a useful way. The work for Shor's algorithm grows slowly with the key size, while the cost of using the key grows quickly. Keys large enough to resist would be impractical, which is why the answer is to change algorithm.

### Does Shor's algorithm break AES-256?

No. Shor's algorithm needs the mathematical structure of public-key cryptography, which AES does not have. AES is affected only by Grover's algorithm, and AES-256 keeps about 128 bits of security against it.

## Sources {#sources}

- Peter Shor, [Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer](https://arxiv.org/abs/quant-ph/9508027)
- Craig Gidney and Martin Ekerå, [How to factor 2048 bit RSA integers in 8 hours using 20 million noisy qubits](https://arxiv.org/abs/1905.09749)
- Craig Gidney, [How to factor 2048 bit RSA integers with less than a million noisy qubits](https://arxiv.org/abs/2505.15917)
- Martin Roetteler and others, [Quantum resource estimates for computing elliptic curve discrete logarithms](https://arxiv.org/abs/1706.06752)
- NIST, [IR 8105: Report on Post-Quantum Cryptography](https://csrc.nist.gov/pubs/ir/8105/final)
