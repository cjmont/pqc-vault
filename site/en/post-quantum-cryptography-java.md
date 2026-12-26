---
key: java-guide
slug: post-quantum-cryptography-java
headline: Post-quantum cryptography in Java: ML-KEM and ML-DSA in the JDK
title: Post-quantum cryptography in Java: ML-KEM and ML-DSA in the JDK
description: What Java includes for post-quantum cryptography and since which JDK: ML-KEM and ML-DSA with runnable examples, hybrid TLS, and what is left to you.
tagline: Which JDK you need, two examples that run, and what the JDK leaves to you when you encrypt data.
about: Java | https://en.wikipedia.org/wiki/Java_(programming_language)
---

## What Java includes {#what}

Java has the two main NIST post-quantum algorithms in the JDK itself, with no extra library, since JDK 24. The pieces arrived over several releases:

| Feature | Since | Proposal |
| --- | --- | --- |
| Key encapsulation API, `javax.crypto.KEM` | JDK 21 | JEP 452 |
| ML-KEM (FIPS 203), key encapsulation | JDK 24 | JEP 496 |
| ML-DSA (FIPS 204), digital signatures | JDK 24 | JEP 497 |
| Key derivation API with HKDF, `javax.crypto.KDF` | JDK 25 | JEP 510 |
| Hybrid key exchange for TLS 1.3 | JDK 27 | JEP 527 |

JDK 25 is the first long-term support release that was published with them. In October 2026 ML-KEM and ML-DSA were also added to the two previous long-term support lines, in the updates 21.0.13 and 17.0.21. On Java 8, on Java 11 and on earlier updates of Java 17 and 21 the algorithms do not exist: asking for `ML-KEM-768` there throws `NoSuchAlgorithmException`. For those versions a library provides them, such as Bouncy Castle or pqc-vault. [Post-quantum encryption on Java 8, 11, 17 and 21]({{page:java-older}}) has a program that checks your runtime.

## ML-KEM in Java {#mlkem}

ML-KEM is a key-encapsulation mechanism. The sender uses the recipient's public key to produce a ciphertext and a shared secret, and the recipient recovers the same secret from the ciphertext. This program runs as it is on JDK 24 or newer, with `java MlKemExample.java`.

```java
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

public class MlKemExample {
    public static void main(String[] args) throws Exception {
        // The recipient creates a key pair and publishes the public key.
        KeyPair recipient = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();

        // The sender encapsulates: a ciphertext to send and a shared secret to keep.
        KEM kem = KEM.getInstance("ML-KEM");
        KEM.Encapsulated sent = kem.newEncapsulator(recipient.getPublic()).encapsulate();

        // The recipient decapsulates the ciphertext and gets the same secret.
        SecretKey received = kem.newDecapsulator(recipient.getPrivate()).decapsulate(sent.encapsulation());

        System.out.println(sent.encapsulation().length); // 1088
        System.out.println(Arrays.equals(sent.key().getEncoded(), received.getEncoded())); // true
    }
}
```

The ciphertext of ML-KEM-768 is 1088 bytes. The shared secret is not yet an encryption key for your data: it goes through a key derivation function first.

![Bytes exchanged to agree on a key with X25519 and with each ML-KEM parameter set.](figure:key-agreement-bytes)

## ML-DSA in Java {#mldsa}

ML-DSA is the post-quantum signature of FIPS 204. It uses the same `Signature` class as RSA and elliptic-curve signatures, so existing signing code changes little.

```java
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;

public class MlDsaExample {
    public static void main(String[] args) throws Exception {
        KeyPair signer = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        byte[] message = "payout.approved po_3301".getBytes(StandardCharsets.UTF_8);

        Signature signing = Signature.getInstance("ML-DSA");
        signing.initSign(signer.getPrivate());
        signing.update(message);
        byte[] signature = signing.sign();
        System.out.println(signature.length); // 3309

        Signature verifying = Signature.getInstance("ML-DSA");
        verifying.initVerify(signer.getPublic());
        verifying.update(message);
        System.out.println(verifying.verify(signature)); // true
    }
}
```

A signature of ML-DSA-65 is 3309 bytes, against 64 bytes for Ed25519. Check that your columns, headers and message limits have room for it.

## From primitives to encrypted data {#construction}

The JDK gives you the algorithms. Encrypting a record that will be stored for years takes more than calling ML-KEM, and these parts are yours to design:

- **A classical exchange next to ML-KEM.** Deployments combine ML-KEM with X25519, available in Java through `KeyAgreement`, so that the data stays safe if either one is broken.
- **A key derivation that mixes both secrets.** The two shared secrets go into HKDF together with the public values of the exchange, which ties the key to this message and this recipient.
- **An authenticated cipher.** AES-256-GCM, through `Cipher`, encrypts the data and detects any change to it.
- **A message format.** The reader has to know the version, the algorithms and where each part starts, today and after the next change.
- **Validation and uniform errors.** Keys and inputs are checked before use, and every decryption failure looks the same to the caller.

How the combination works, and why it is done this way, is in [Hybrid post-quantum encryption]({{page:hybrid-encryption}}).

![How pqc-vault combines X25519 and ML-KEM-768 into one AES-256-GCM key.](figure:hybrid-key)

## Post-quantum TLS in Java {#tls}

JDK 27 adds hybrid key exchange to TLS 1.3. X25519MLKEM768 is the first entry of the default list, so code that uses the `javax.net.ssl` classes gets it without changes when the server supports it.

That protects a connection while it lasts. It does not protect what you write to a database, a queue or a file: stored data needs its own encryption, as in the previous section.

## pqc-vault and Java {#pqc-vault}

pqc-vault is that construction, already built and tested, for Node.js, Python, Java and Rust. The four packages write the same format, so a Java service opens what a Node.js, Python or Rust service sealed, and the other way round.

The Java package is `io.github.cjmont:pqc-vault` on Maven Central: one JAR with no dependencies, for Java 8 or newer. It does not use the JDK's ML-KEM and ML-DSA classes, so it does not depend on the version of the JDK. The step-by-step guide is [Post-quantum encryption in Java]({{page:java-tutorial}}). [ML-KEM in Java]({{page:java-ml-kem}}) and [ML-DSA in Java]({{page:java-ml-dsa}}) take each algorithm in turn, and [Post-quantum encryption in Spring Boot]({{page:java-spring-boot}}) encrypts a database column.

For a service on Node.js, Python or Rust, the tutorials are [Post-quantum encryption in Node.js]({{page:node-tutorial}}), [Post-quantum encryption in Python]({{page:python-tutorial}}) and [Post-quantum encryption in Rust]({{page:rust-tutorial}}).

## Frequently asked questions {#faq}

### Does Java support post-quantum cryptography?

Yes. ML-KEM (FIPS 203) and ML-DSA (FIPS 204) are part of the JDK since JDK 24, and hybrid key exchange for TLS 1.3 since JDK 27. Java 21 and Java 17 have ML-KEM and ML-DSA too, from the updates 21.0.13 and 17.0.21. No extra library is needed there.

### Which Java version do I need for ML-KEM and ML-DSA?

JDK 24 or newer, or a current update of an older long-term support line: 21.0.13 or newer on Java 21, and 17.0.21 or newer on Java 17. Java 8 and Java 11 do not have them; there a library such as Bouncy Castle or pqc-vault provides them.

### Is ML-KEM in Java a hybrid?

No. The JDK gives you ML-KEM on its own. To make it hybrid you combine it with a classical exchange such as X25519 and derive one key from both secrets.

### Does Java use post-quantum key exchange in TLS?

From JDK 27, TLS 1.3 offers the hybrid group X25519MLKEM768 by default. Earlier versions do not include it.

### Is there a pqc-vault package for Java?

Yes: `io.github.cjmont:pqc-vault` on Maven Central, for Java 8 or newer. It is one JAR with the native library for Linux, macOS and Windows inside, and it reads and writes the same format as the Node.js, Python and Rust packages. A Java program can also use the JDK's ML-KEM and ML-DSA directly, as this page shows.

## Sources {#sources}

- OpenJDK, [JEP 452: Key Encapsulation Mechanism API](https://openjdk.org/jeps/452)
- OpenJDK, [JEP 496: Quantum-Resistant Module-Lattice-Based Key Encapsulation Mechanism](https://openjdk.org/jeps/496)
- OpenJDK, [JEP 497: Quantum-Resistant Module-Lattice-Based Digital Signature Algorithm](https://openjdk.org/jeps/497)
- OpenJDK, [JEP 510: Key Derivation Function API](https://openjdk.org/jeps/510)
- OpenJDK, [JEP 527: Post-Quantum Hybrid Key Exchange for TLS 1.3](https://openjdk.org/jeps/527)
- [Bouncy Castle for Java](https://github.com/bcgit/bc-java)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- NIST, [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
