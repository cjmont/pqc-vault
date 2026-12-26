---
key: java-tutorial
slug: post-quantum-encryption-java
requires: maven
headline: Post-quantum encryption in Java: a step-by-step tutorial
title: Post-quantum encryption in Java: step-by-step tutorial
description: Encrypt and sign data in Java with post-quantum cryptography. Add pqc-vault from Maven Central, seal a record with ML-KEM-768, handle errors and sign with ML-DSA-65.
tagline: From the Maven dependency to encrypted records and signed messages, with code you can paste and run.
about: Java | https://en.wikipedia.org/wiki/Java_(programming_language)
---

## What you will build {#goal}

A small Java program that encrypts a record so that only the holder of a secret key can read it, refuses a record that was moved or modified, and signs a message. The encryption is hybrid post-quantum: X25519 and ML-KEM-768 agree on the key, and AES-256-GCM encrypts the data. You need Java 8 or newer.

## Step 1: add the dependency {#install}

With Maven:

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>{{version}}</version>
</dependency>
```

With Gradle:

```kotlin
implementation("io.github.cjmont:pqc-vault:{{version}}")
```

It is one JAR with no dependencies. The cryptography runs in a native library that ships inside the JAR for Linux (glibc and musl, so Alpine works), macOS and Windows, on x64 and arm64, so nothing is compiled and nothing else is installed. Everything is a static method of the class `PqcVault`.

## Step 2: create a key pair {#keys}

A key pair has a public key, which encrypts, and a secret key, which decrypts. Create it once and store the two halves in different places.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.util.Arrays;
import java.util.Base64;

public class Keys {
    public static void main(String[] args) {
        KeyPair keys = PqcVault.generateKeypair();
        byte[] publicKey = keys.publicKey();
        byte[] secretKey = keys.secretKey();
        System.out.println(publicKey.length + " " + secretKey.length); // 1222 2438

        // Keys are bytes. Store them as base64 text, for example in a secret manager.
        String stored = Base64.getEncoder().encodeToString(secretKey);
        byte[] restored = Base64.getDecoder().decode(stored);

        // The public key can always be recomputed from the secret key.
        System.out.println(Arrays.equals(PqcVault.publicKeyFromSecret(restored), publicKey)); // true
    }
}
```

Give the public key to every service that writes data. Keep the secret key only where data is read, in a secret manager or a key management service, and never in the repository.

## Step 3: encrypt and decrypt a record {#encrypt}

`seal` encrypts to the public key and `open` decrypts with the secret key. The associated data, `aad`, says where the record belongs. It is not stored in the result, but the record only opens with the same value.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class SealRecord {
    public static void main(String[] args) {
        KeyPair keys = PqcVault.generateKeypair();

        String json = "{\"name\":\"Ada Lovelace\",\"iban\":\"ES9121000418450200051332\"}";
        byte[] record = json.getBytes(StandardCharsets.UTF_8);
        byte[] aad = "customers/842".getBytes(StandardCharsets.UTF_8);

        byte[] sealed = PqcVault.seal(record, keys.publicKey(), aad);
        System.out.println(sealed.length - record.length); // 1155

        // Store `sealed` in a binary column, or as base64 text.
        byte[] opened = PqcVault.open(sealed, keys.secretKey(), aad);
        System.out.println(new String(opened, StandardCharsets.UTF_8).equals(json)); // true
    }
}
```

The methods take and return `byte[]` and never modify their arguments. Text and objects are converted to bytes before sealing and back after opening.

![The bytes of a message sealed by pqc-vault. The fixed overhead is 1155 bytes.](figure:sealed-message)

## Step 4: handle failures {#errors}

Every failure is a subclass of `PqcVaultException`, an unchecked exception with a stable `code()`. `open` throws the same exception for a wrong key, a modified message and different associated data, so an attacker learns nothing from the difference.

```java
import io.github.cjmont.pqcvault.DecryptionFailedException;
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class Refuse {
    public static void main(String[] args) {
        KeyPair keys = PqcVault.generateKeypair();
        byte[] balance = "balance 1250.00".getBytes(StandardCharsets.UTF_8);
        byte[] sealed = PqcVault.seal(balance, keys.publicKey(), "accounts/7".getBytes(StandardCharsets.UTF_8));

        try {
            // The record was copied to another account.
            PqcVault.open(sealed, keys.secretKey(), "accounts/8".getBytes(StandardCharsets.UTF_8));
        } catch (DecryptionFailedException error) {
            System.out.println("refused " + error.code()); // refused ERR_PQC_DECRYPTION_FAILED
        }
    }
}
```

A `null` argument throws `NullPointerException` with the name of the parameter. The associated data and the signing context are the exception: there `null` means none.

## Step 5: sign and verify {#sign}

Signatures use a separate key pair. They are hybrid as well: Ed25519 and ML-DSA-65, and both must verify.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class SignEvent {
    public static void main(String[] args) {
        KeyPair keys = PqcVault.generateSigningKeypair();
        byte[] message = "{\"event\":\"payout.approved\",\"id\":\"po_3301\"}".getBytes(StandardCharsets.UTF_8);
        byte[] webhook = "webhook".getBytes(StandardCharsets.UTF_8);
        byte[] invoice = "invoice".getBytes(StandardCharsets.UTF_8);

        byte[] signature = PqcVault.sign(message, keys.secretKey(), webhook);
        System.out.println(signature.length); // 3379

        System.out.println(PqcVault.verify(message, signature, keys.publicKey(), webhook)); // true
        System.out.println(PqcVault.verify(message, signature, keys.publicKey(), invoice)); // false
    }
}
```

`verify` returns `false` when a signature does not verify. It does not throw, so check its result.

## Threads {#threads}

The methods are thread safe and blocking. There is no shared state, no instance to create and nothing to close, so a thread pool can call them directly.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;

public class InParallel {
    public static void main(String[] args) {
        KeyPair keys = PqcVault.generateKeypair();
        byte[] data = "hello".getBytes(StandardCharsets.UTF_8);

        CompletableFuture<byte[]> opened = CompletableFuture
                .supplyAsync(() -> PqcVault.seal(data, keys.publicKey()))
                .thenApply(sealed -> PqcVault.open(sealed, keys.secretKey()));

        System.out.println(new String(opened.join(), StandardCharsets.UTF_8)); // hello
    }
}
```

## The native library {#native}

The first call unpacks the native library from the JAR into the temporary directory and loads it. Three things are worth knowing before deploying:

- **Java 24 and newer** warn when a library loads native code. Start the application with `--enable-native-access=ALL-UNNAMED`, or with `--enable-native-access=io.github.cjmont.pqcvault` if the JAR is on the module path.
- **A temporary directory mounted without permission to execute** cannot load a library. Name another directory with `-Dpqcvault.tmpdir=/path`.
- **Android is not supported.** The JAR carries libraries for Linux, macOS and Windows.

## The same format in Node.js, Python and Rust {#interop}

The Java package, the npm package, the Python package and the Rust crate are the same Rust code underneath and write the same bytes. A record sealed in Java opens in Node.js, in Python and in Rust, and a signature made in one verifies in the others. The repository tests this with fixed vectors that every package must read.

The steps are the same in the other languages: [Post-quantum encryption in Node.js]({{page:node-tutorial}}), [Post-quantum encryption in Python]({{page:python-tutorial}}) and [Post-quantum encryption in Rust]({{page:rust-tutorial}}).

## What about the JDK? {#builtin}

The JDK has ML-KEM and ML-DSA since JDK 24 (and in Java 21 and 17 from the updates 21.0.13 and 17.0.21), and hybrid key exchange for TLS 1.3 since JDK 27. [Post-quantum cryptography in Java]({{page:java-guide}}) shows how to use them. They are the primitives: a key encapsulation and a signature.

To encrypt a record that will sit in a database for years you need more than a primitive: the classical exchange next to the post-quantum one, a key derived from both, an authenticated cipher, a versioned format and the checks on every input. pqc-vault is that construction, it runs on Java 8 and newer, and its output is read by services written in other languages.

## More Java tutorials {#more}

Each of these pages takes one task and solves it with code that runs:

- [ML-KEM in Java]({{page:java-ml-kem}}): what one call to `seal` does with ML-KEM-768, and the KEM API of the JDK next to it.
- [ML-DSA in Java]({{page:java-ml-dsa}}): signatures with a context, a webhook that is verified, and ML-DSA-65 on its own.
- [Encrypt a file in Java]({{page:java-file}}): a small file in one call, a large file in parts, and a signed file.
- [Post-quantum encryption in Spring Boot]({{page:java-spring-boot}}): an encrypted JPA column, from a sample project with tests.
- [Java 8, 11, 17 and 21]({{page:java-older}}): which versions have ML-KEM and ML-DSA, and how to encrypt on all of them.
- [Key rotation in Java]({{page:java-key-rotation}}): key identifiers, re-encryption and retiring a key without downtime.

## Before production {#production}

- **Separate the keys.** Services that only write data need the public key. Only the service that reads holds the secret key.
- **Name your keys.** Store a key identifier next to each sealed record, so that keys can be rotated.
- **Bind records to their place.** Use the associated data for the tenant, the table and the row.
- **Mind the sizes.** A sealed record is 1155 bytes longer than the data, and a signature is 3379 bytes.
- **Do not log secrets.** Never write secret keys or decrypted data to logs. A key pair prints its secret half as redacted, and `destroy()` overwrites the copy it holds, but the arrays you receive are yours to guard.

## Frequently asked questions {#faq}

### How do I encrypt data with ML-KEM in Java?

Add the dependency `io.github.cjmont:pqc-vault`, create a key pair with `PqcVault.generateKeypair()` and call `PqcVault.seal(data, publicKey)`. To decrypt, call `PqcVault.open(sealed, secretKey)`. The key is agreed with X25519 and ML-KEM-768 together and the data is encrypted with AES-256-GCM.

### Which Java versions and platforms does pqc-vault support?

Java 8 and newer, on Linux (glibc and musl), macOS and Windows, on x64 and arm64. One JAR carries the native library for the eight platforms. Android is not supported.

### Do I need Rust or a C compiler to use it?

No. The native library is already compiled and ships inside the JAR. It is unpacked and loaded on the first call.

### Is it thread safe?

Yes. Every method is a static method with no shared state. They are blocking, so in asynchronous code run them on a thread pool.

### Can Java open data that Node.js, Python or Rust encrypted?

Yes. The four packages write the same format, so data sealed by any of them opens in the others with the same keys, and signatures verify across them.

### Is the data safe against quantum computers?

The key is agreed with X25519 and ML-KEM-768 together, and no quantum attack is known against ML-KEM-768. An attacker has to break both to read the data.

## Sources {#sources}

- [pqc-vault documentation]({{page:index}}): the full API, sizes and error codes
- [pqc-vault on Maven Central](https://central.sonatype.com/artifact/io.github.cjmont/pqc-vault)
- OpenJDK, [JEP 472: Prepare to Restrict the Use of JNI](https://openjdk.org/jeps/472)
- OpenJDK, [JEP 496: Quantum-Resistant Module-Lattice-Based Key Encapsulation Mechanism](https://openjdk.org/jeps/496)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- NIST, [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
