---
key: java-ml-kem
slug: ml-kem-java
requires: maven
headline: ML-KEM in Java: how to encrypt data with ML-KEM-768
title: ML-KEM in Java: encrypt data with ML-KEM-768 (Kyber)
description: Use ML-KEM (Kyber) in Java, step by step. Encrypt with X25519 and ML-KEM-768 on Java 8 or newer, with code you can run, key sizes and the KEM API of the JDK.
tagline: What ML-KEM gives you, what it does not, and a complete Java example that encrypts with ML-KEM-768.
about: Kyber | https://en.wikipedia.org/wiki/Kyber
---

## What ML-KEM does {#what}

ML-KEM is the key encapsulation mechanism that NIST standardized in FIPS 203. It came from the algorithm called Kyber. A sender uses the recipient's public key to produce two things: a ciphertext to send and a 32-byte shared secret to keep. The recipient gets the same secret from the ciphertext with the secret key. No quantum attack is known against it.

ML-KEM does not encrypt your data. It agrees on a secret, and a cipher such as AES-256-GCM encrypts the data with a key derived from that secret. Code that uses ML-KEM alone is half of an encryption scheme.

| Parameter set | Public key | Ciphertext | Shared secret | NIST security category |
| --- | --- | --- | --- | --- |
| ML-KEM-512 | 800 bytes | 768 bytes | 32 bytes | 1 |
| ML-KEM-768 | 1184 bytes | 1088 bytes | 32 bytes | 3 |
| ML-KEM-1024 | 1568 bytes | 1568 bytes | 32 bytes | 5 |

![Bytes exchanged to agree on a key with X25519 and with each ML-KEM parameter set.](figure:key-agreement-bytes)

## Three ways to use ML-KEM in Java {#options}

| | Java version | What you get |
| --- | --- | --- |
| The JDK (`javax.crypto.KEM`) | JDK 24 or newer, Java 21 from 21.0.13, Java 17 from 17.0.21 | The ML-KEM primitive. You add the classical exchange, the key derivation, the cipher and the format. |
| Bouncy Castle | Java 8 or newer, Bouncy Castle 1.79 or newer | The ML-KEM primitive as a security provider. You add the same pieces. |
| pqc-vault | Java 8 or newer | Complete encryption in one call: X25519 and ML-KEM-768 together, HKDF-SHA256 and AES-256-GCM, in a versioned format. |

This page uses pqc-vault for the encryption and shows the JDK primitive at the end, so you can see what each one does.

## Step 1: add the dependency {#install}

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>{{version}}</version>
</dependency>
```

With Gradle: `implementation("io.github.cjmont:pqc-vault:{{version}}")`. It is one JAR with no dependencies, for Java 8 or newer.

## Step 2: encrypt with ML-KEM-768 {#encrypt}

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class MlKemEncrypt {
    public static void main(String[] args) {
        // The recipient creates the key pair once. The public key holds an
        // X25519 key and an ML-KEM-768 encapsulation key.
        KeyPair recipient = PqcVault.generateKeypair();
        System.out.println(recipient.publicKey().length); // 1222

        // The sender needs only the public key.
        byte[] data = "card ending 4242".getBytes(StandardCharsets.UTF_8);
        byte[] sealed = PqcVault.seal(data, recipient.publicKey());
        System.out.println(sealed.length - data.length); // 1155

        // The recipient decapsulates and decrypts with the secret key.
        byte[] opened = PqcVault.open(sealed, recipient.secretKey());
        System.out.println(new String(opened, StandardCharsets.UTF_8)); // card ending 4242
    }
}
```

`seal` is the sender's side: it encapsulates to the public key and encrypts the data. `open` is the recipient's side: it decapsulates with the secret key and decrypts. The sealed message carries everything the recipient needs, so you store or send one array of bytes.

## What happens inside one call {#inside}

1. `seal` checks the public key, as FIPS 203 requires for an encapsulation key.
2. It runs an X25519 exchange with a new ephemeral key and an ML-KEM-768 encapsulation. That gives two shared secrets.
3. HKDF-SHA256 derives one AES-256-GCM key from both secrets, the ML-KEM ciphertext, the ephemeral key and the recipient's public key.
4. AES-256-GCM encrypts the data and authenticates it.

![How pqc-vault combines X25519 and ML-KEM-768 into one AES-256-GCM key.](figure:hybrid-key)

The result is 1155 bytes longer than the data: a 7-byte header, the X25519 ephemeral key (32 bytes), the ML-KEM-768 ciphertext (1088 bytes), the nonce (12 bytes) and the authentication tag (16 bytes).

The X25519 half is there on purpose. ML-KEM is a young standard. If a weakness is found in it, the data is still protected by X25519, and if a quantum computer breaks X25519, the data is still protected by ML-KEM. An attacker has to break both.

## Step 3: one key pair, many records {#records}

A key pair is created once and used for every record. Each call runs a new encapsulation, so two records never share a key.

```java
import io.github.cjmont.pqcvault.DecryptionFailedException;
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class MlKemRecords {
    public static void main(String[] args) {
        KeyPair recipient = PqcVault.generateKeypair();
        byte[] data = "same text".getBytes(StandardCharsets.UTF_8);

        // Every call runs a new encapsulation, so the same data seals to different bytes.
        byte[] first = PqcVault.seal(data, recipient.publicKey());
        byte[] second = PqcVault.seal(data, recipient.publicKey());
        System.out.println(Arrays.equals(first, second)); // false

        // Another key pair cannot open it.
        KeyPair other = PqcVault.generateKeypair();
        try {
            PqcVault.open(first, other.secretKey());
        } catch (DecryptionFailedException error) {
            System.out.println(error.code()); // ERR_PQC_DECRYPTION_FAILED
        }
    }
}
```

Because the output is different every time, you cannot search or compare encrypted values. Two equal records look unrelated, which is what you want from encryption.

## The ML-KEM primitive of the JDK {#jdk}

The JDK has ML-KEM behind the `javax.crypto.KEM` class, from JDK 24 and in the current updates of Java 21 and 17. This is the primitive on its own: it ends with a shared secret, and nothing has been encrypted yet.

```java
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

public class JdkMlKem {
    public static void main(String[] args) throws Exception {
        KeyPair recipient = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();

        KEM kem = KEM.getInstance("ML-KEM");
        KEM.Encapsulated sent = kem.newEncapsulator(recipient.getPublic()).encapsulate();
        SecretKey received = kem.newDecapsulator(recipient.getPrivate()).decapsulate(sent.encapsulation());

        System.out.println(sent.encapsulation().length); // 1088
        System.out.println(sent.key().getEncoded().length); // 32
        System.out.println(Arrays.equals(sent.key().getEncoded(), received.getEncoded())); // true
    }
}
```

To turn that into encryption you still have to add the X25519 exchange, derive the cipher key from both secrets, encrypt with an authenticated cipher and define how the pieces are stored. [Post-quantum cryptography in Java]({{page:java-guide}}) walks through the JDK classes, and [Hybrid post-quantum encryption]({{page:hybrid-encryption}}) explains why the two exchanges are combined.

## Sizes to plan for {#sizes}

| | Bytes |
| --- | --- |
| Public key (X25519 and ML-KEM-768) | 1222 |
| Secret key | 2438 |
| Sealed message | data + 1155 |

A database column for a sealed value needs the length of the data plus 1155 bytes. As base64 text it is one third longer.

## Frequently asked questions {#faq}

### How do I use ML-KEM in Java?

On a JDK that includes it, use `KeyPairGenerator.getInstance("ML-KEM-768")` and `KEM.getInstance("ML-KEM")`. On any Java from version 8, add `io.github.cjmont:pqc-vault` and call `PqcVault.seal(data, publicKey)` and `PqcVault.open(sealed, secretKey)`, which encrypt with X25519 and ML-KEM-768 together.

### Is ML-KEM the same as Kyber?

ML-KEM is the standard that came from Kyber. FIPS 203 changed details of the algorithm, so the two do not interoperate. New code should use ML-KEM. [ML-KEM vs Kyber]({{page:ml-kem}}) lists what changed.

### Can ML-KEM encrypt data directly?

No. ML-KEM produces a shared secret. The data is encrypted with a symmetric cipher, such as AES-256-GCM, under a key derived from that secret.

### Which Java version has ML-KEM?

JDK 24 added it. Java 21 has it from the update 21.0.13 and Java 17 from the update 17.0.21, both of October 2026. Java 8, Java 11 and earlier updates of 17 and 21 do not have it; a library such as pqc-vault or Bouncy Castle provides it there. [Post-quantum encryption on Java 8, 11, 17 and 21]({{page:java-older}}) shows how to check your runtime.

### Which ML-KEM parameter set should I use?

ML-KEM-768 is the common choice: NIST security category 3, comparable to AES-192. pqc-vault uses ML-KEM-768 and always combines it with X25519.

### Is ML-KEM-768 safe against quantum computers?

No quantum attack is known against ML-KEM-768, and NIST rates it at security category 3. That is the reason to combine it with X25519 rather than replace X25519: the data stays protected if either of the two holds.

## Sources {#sources}

- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- OpenJDK, [JEP 452: Key Encapsulation Mechanism API](https://openjdk.org/jeps/452)
- OpenJDK, [JEP 496: Quantum-Resistant Module-Lattice-Based Key Encapsulation Mechanism](https://openjdk.org/jeps/496)
- [pqc-vault on Maven Central](https://central.sonatype.com/artifact/io.github.cjmont/pqc-vault)
- [Post-quantum encryption in Java]({{page:java-tutorial}}): the step-by-step tutorial for the whole library
