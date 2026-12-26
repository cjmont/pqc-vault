---
key: java-older
slug: post-quantum-encryption-java-8-11-17
requires: maven
headline: Post-quantum encryption on Java 8, 11, 17 and 21
title: Post-quantum encryption on Java 8, 11, 17 and 21
description: Java 8 and 11 have no ML-KEM or ML-DSA. Java 17 and 21 got them in October 2026. Check your runtime and add post-quantum encryption without a JDK upgrade.
tagline: Which Java versions have ML-KEM and ML-DSA, how to check the one you run, and how to encrypt on any of them.
about: Java | https://en.wikipedia.org/wiki/Java_(programming_language)
---

## Which Java versions have post-quantum cryptography? {#versions}

ML-KEM (FIPS 203) and ML-DSA (FIPS 204) entered the JDK in JDK 24. In October 2026 they were also added to the two previous long-term support lines, in the updates 21.0.13 and 17.0.21. Java 8 and Java 11 do not have them.

| Java version | ML-KEM and ML-DSA in the JDK | Notes |
| --- | --- | --- |
| Java 8 | No | |
| Java 11 | No | |
| Java 17 | From 17.0.21 | Updates up to 17.0.20 do not have them. |
| Java 21 | From 21.0.13 | Updates up to 21.0.12 have the `javax.crypto.KEM` interface with no ML-KEM behind it. |
| JDK 24 | Yes | Not a long-term support release. |
| JDK 25 | Yes | The first long-term support release published with both. |

So the answer for Java 17 and 21 depends on the update, not on the major version. A service on 21.0.12 and a service on 21.0.13 are both "on Java 21", and only the second has ML-KEM. Code that calls `KEM.getInstance("ML-KEM")` compiles on both and throws `NoSuchAlgorithmException` on the first.

These results come from running the program of the next section on Eclipse Temurin builds of Java 8, 11, 17 (17.0.18 to 17.0.21) and 21 (21.0.10 to 21.0.13), and on Amazon Corretto 11, 17 and 21.

## Check the Java you run {#check}

This program compiles for Java 8 and says whether the runtime has the two algorithms. Run it in the same image or on the same host as your service.

```java
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;

public class PqcCheck {
    static boolean has(String algorithm) {
        try {
            KeyPairGenerator.getInstance(algorithm);
            return true;
        } catch (NoSuchAlgorithmException missing) {
            return false;
        }
    }

    public static void main(String[] args) {
        System.out.println("Java " + System.getProperty("java.version"));
        System.out.println("ML-KEM-768: " + has("ML-KEM-768"));
        System.out.println("ML-DSA-65: " + has("ML-DSA-65"));
    }
}
```

On 21.0.12 it prints `false` twice, and on 21.0.13 it prints `true` twice. If your code depends on the JDK's ML-KEM, make the same check when the application starts, so that an older base image fails at deployment and not on the first request.

## The options {#options}

| Option | What it takes | What you get |
| --- | --- | --- |
| Update Java 17 or 21 to the current update | A new base image or JDK package, with no change of major version | The ML-KEM and ML-DSA primitives. You still build the hybrid scheme, the cipher and the format. |
| Move from Java 8 or 11 to a newer long-term support release | A migration of the whole service | The same primitives. |
| Bouncy Castle | A dependency (version 1.79 or newer), which runs on Java 8 | The ML-KEM and ML-DSA primitives as a security provider. You still build the rest. |
| pqc-vault | A dependency, which runs on Java 8 | Finished operations: hybrid encryption (X25519 and ML-KEM-768 with AES-256-GCM) and hybrid signatures (Ed25519 and ML-DSA-65). |

Waiting has a cost. Data encrypted today with a classical key exchange can be recorded now and decrypted when a quantum computer exists. [Harvest now, decrypt later]({{page:harvest-now-decrypt-later}}) explains why data that must stay secret for years is the urgent case.

## Step 1: add the dependency {#install}

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>{{version}}</version>
</dependency>
```

With Gradle: `implementation("io.github.cjmont:pqc-vault:{{version}}")`. The JAR is compiled for Java 8 and has no dependencies. The cryptography runs in a native library that ships inside the JAR for Linux (glibc and musl), macOS and Windows, on x64 and arm64, so it does not depend on what the JDK includes.

## Step 2: encrypt and sign on any Java from 8 {#run}

This program uses only what Java 8 has: no `var`, no records, no newer library methods. The same source was compiled for Java 8 and run on Java 8, 11, 17, 21 and 25.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class OnEveryJava {
    public static void main(String[] args) {
        System.out.println("Java " + System.getProperty("java.version"));

        // Encryption: X25519 and ML-KEM-768, then AES-256-GCM.
        KeyPair keys = PqcVault.generateKeypair();
        byte[] record = "patient 4471: allergy to penicillin".getBytes(StandardCharsets.UTF_8);
        byte[] place = "patients/4471".getBytes(StandardCharsets.UTF_8);
        byte[] sealed = PqcVault.seal(record, keys.publicKey(), place);
        byte[] opened = PqcVault.open(sealed, keys.secretKey(), place);
        System.out.println(new String(opened, StandardCharsets.UTF_8)); // patient 4471: allergy to penicillin

        // Signatures: Ed25519 and ML-DSA-65.
        KeyPair signer = PqcVault.generateSigningKeypair();
        byte[] signature = PqcVault.sign(record, signer.secretKey());
        System.out.println(PqcVault.verify(record, signature, signer.publicKey())); // true
    }
}
```

## What changes between versions {#differences}

The code is the same on every version. What differs is how the application is started:

- **Java 8 to 23.** Nothing to configure.
- **Java 24 and newer.** The JVM warns when a library loads native code. Start the application with `--enable-native-access=ALL-UNNAMED`.
- **The module path (Java 9 and newer).** The JAR has the module name `io.github.cjmont.pqcvault`. Add `requires io.github.cjmont.pqcvault;` to your `module-info.java`, and on Java 24 or newer start with `--enable-native-access=io.github.cjmont.pqcvault`.

Android is not supported: the JAR carries libraries for Linux, macOS and Windows.

## The JDK and pqc-vault together {#later}

Having ML-KEM in the JDK does not force a change. pqc-vault works the same on every version, and the data it wrote stays readable. Its format is its own: a sealed message holds an X25519 exchange, an ML-KEM-768 ciphertext and the AES-256-GCM output, so the JDK's `KEM` class alone does not read it. Services written in Node.js, Python and Rust read it with the same library.

[Post-quantum cryptography in Java]({{page:java-guide}}) shows how to use the JDK's own classes.

## Frequently asked questions {#faq}

### Does Java 8 support post-quantum cryptography?

Not in the JDK. Java 8 has no ML-KEM and no ML-DSA. A library adds them: pqc-vault runs on Java 8 and gives hybrid encryption and signatures, and Bouncy Castle 1.79 or newer gives the primitives.

### Does Java 11 have ML-KEM?

No. Java 11 has neither ML-KEM nor ML-DSA. On Java 11 you use a library.

### Does Java 17 have ML-KEM?

From the update 17.0.21, of October 2026. Earlier updates of Java 17 do not have it.

### Does Java 21 have ML-KEM?

From the update 21.0.13, of October 2026. Earlier updates of Java 21 have the `javax.crypto.KEM` interface but no ML-KEM implementation, so `KEM.getInstance("ML-KEM")` fails there.

### Which is the first Java LTS with ML-KEM and ML-DSA?

JDK 25 is the first long-term support release that was published with them. Java 21 and Java 17 received them later, in the updates 21.0.13 and 17.0.21.

### Do I have to upgrade the JDK to protect data against quantum computers?

No. You can add post-quantum encryption to a service on Java 8, 11, 17 or 21 with a dependency, and update the JDK on its own schedule.

### Is the data safe against quantum computers?

The key is agreed with X25519 and ML-KEM-768 together, and no quantum attack is known against ML-KEM-768. An attacker has to break both to read the data.

## Sources {#sources}

- OpenJDK, [JEP 452: Key Encapsulation Mechanism API](https://openjdk.org/jeps/452)
- OpenJDK, [JEP 496: Quantum-Resistant Module-Lattice-Based Key Encapsulation Mechanism](https://openjdk.org/jeps/496)
- OpenJDK, [JEP 497: Quantum-Resistant Module-Lattice-Based Digital Signature Algorithm](https://openjdk.org/jeps/497)
- OpenJDK bug system, [JDK-8298390: Implement JEP 496](https://bugs.openjdk.org/browse/JDK-8298390) and [JDK-8298387: Implement JEP 497](https://bugs.openjdk.org/browse/JDK-8298387), with the updates that include them
- OpenJDK, [JEP 472: Prepare to Restrict the Use of JNI](https://openjdk.org/jeps/472)
- Bouncy Castle, [bcprov-jdk18on on Maven Central](https://central.sonatype.com/artifact/org.bouncycastle/bcprov-jdk18on)
- [Post-quantum encryption in Java]({{page:java-tutorial}}): the step-by-step tutorial for the whole library
