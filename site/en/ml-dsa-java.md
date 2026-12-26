---
key: java-ml-dsa
slug: ml-dsa-java
requires: maven
headline: ML-DSA in Java: how to sign and verify with ML-DSA-65
title: ML-DSA in Java: sign and verify with ML-DSA-65 (Dilithium)
description: Sign and verify in Java with ML-DSA (Dilithium). Hybrid Ed25519 and ML-DSA-65 signatures on Java 8 or newer, a webhook example, the sizes and the JDK API.
tagline: Post-quantum digital signatures in Java, from the first signature to a webhook you can verify.
about: Digital signature | https://en.wikipedia.org/wiki/Digital_signature
---

## What ML-DSA does {#what}

ML-DSA is the digital signature algorithm that NIST standardized in FIPS 204. It came from the algorithm called Dilithium. The holder of a secret key signs a message, and anyone with the public key checks that the message is the one that was signed and that it was signed with that key. No quantum attack is known against it.

| Parameter set | Public key | Signature | NIST security category |
| --- | --- | --- | --- |
| ML-DSA-44 | 1312 bytes | 2420 bytes | 2 |
| ML-DSA-65 | 1952 bytes | 3309 bytes | 3 |
| ML-DSA-87 | 2592 bytes | 4627 bytes | 5 |

![Signature sizes in bytes: Ed25519 and RSA-2048 next to Falcon, ML-DSA and SLH-DSA.](figure:signature-sizes)

## Three ways to sign with ML-DSA in Java {#options}

| | Java version | What you get |
| --- | --- | --- |
| The JDK (`java.security.Signature`) | JDK 24 or newer, Java 21 from 21.0.13, Java 17 from 17.0.21 | ML-DSA on its own. |
| Bouncy Castle | Java 8 or newer, Bouncy Castle 1.79 or newer | ML-DSA on its own, as a security provider. |
| pqc-vault | Java 8 or newer | A hybrid signature, Ed25519 and ML-DSA-65 together, with a context and a versioned format. |

## Step 1: add the dependency {#install}

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>{{version}}</version>
</dependency>
```

With Gradle: `implementation("io.github.cjmont:pqc-vault:{{version}}")`. It is one JAR with no dependencies, for Java 8 or newer.

## Step 2: sign and verify {#sign}

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class SignAndVerify {
    public static void main(String[] args) {
        // The signer creates the key pair once and publishes the public key.
        KeyPair signer = PqcVault.generateSigningKeypair();
        System.out.println(signer.publicKey().length + " " + signer.secretKey().length); // 1990 70

        byte[] order = "transfer 1000 EUR to ES91".getBytes(StandardCharsets.UTF_8);
        byte[] signature = PqcVault.sign(order, signer.secretKey());
        System.out.println(signature.length); // 3379

        System.out.println(PqcVault.verify(order, signature, signer.publicKey())); // true

        // One changed character and the signature no longer verifies.
        byte[] changed = "transfer 9000 EUR to ES91".getBytes(StandardCharsets.UTF_8);
        System.out.println(PqcVault.verify(changed, signature, signer.publicKey())); // false
    }
}
```

The signature is hybrid: an Ed25519 signature and an ML-DSA-65 signature over the same message, and `verify` returns `true` only when both are valid. A forger has to break both algorithms.

`verify` returns `false` for a signature that does not verify, including one with the wrong length. It does not throw, so always check its result. A public key that is not a valid key does throw, with `RejectedKeyException`.

## Step 3: say what the signature is for {#context}

A context is a label of up to 255 bytes that is bound into the signature. The same context has to be given to `verify`. It stops a signature made for one purpose from being accepted for another.

```java
import io.github.cjmont.pqcvault.ContextTooLongException;
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class SignWithContext {
    public static void main(String[] args) {
        KeyPair signer = PqcVault.generateSigningKeypair();
        byte[] message = "user 842".getBytes(StandardCharsets.UTF_8);
        byte[] login = "login/v1".getBytes(StandardCharsets.UTF_8);
        byte[] payment = "payment/v1".getBytes(StandardCharsets.UTF_8);

        byte[] signature = PqcVault.sign(message, signer.secretKey(), login);
        System.out.println(PqcVault.verify(message, signature, signer.publicKey(), login)); // true
        System.out.println(PqcVault.verify(message, signature, signer.publicKey(), payment)); // false
        System.out.println(PqcVault.verify(message, signature, signer.publicKey())); // false

        try {
            PqcVault.sign(message, signer.secretKey(), new byte[PqcVault.MAX_CONTEXT_LENGTH + 1]);
        } catch (ContextTooLongException error) {
            System.out.println(error.code()); // ERR_PQC_CONTEXT_TOO_LONG
        }
    }
}
```

## Step 4: verify a webhook {#webhook}

A common use: a service sends an event over HTTP and signs the body. The receiver holds the sender's public key and refuses any request whose signature does not verify.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class VerifyWebhook {
    private static final byte[] CONTEXT = "webhook/v1".getBytes(StandardCharsets.UTF_8);

    // The sender signs the exact bytes of the body and sends the signature in a header, as base64.
    static boolean accept(byte[] body, String signatureHeader, byte[] senderPublicKey) {
        byte[] signature;
        try {
            signature = Base64.getDecoder().decode(signatureHeader);
        } catch (IllegalArgumentException notBase64) {
            return false;
        }
        return PqcVault.verify(body, signature, senderPublicKey, CONTEXT);
    }

    public static void main(String[] args) {
        KeyPair sender = PqcVault.generateSigningKeypair();
        byte[] body = "{\"event\":\"payout.approved\",\"amount\":1000}".getBytes(StandardCharsets.UTF_8);
        String header = Base64.getEncoder().encodeToString(PqcVault.sign(body, sender.secretKey(), CONTEXT));

        System.out.println(accept(body, header, sender.publicKey())); // true

        byte[] changed = "{\"event\":\"payout.approved\",\"amount\":9000}".getBytes(StandardCharsets.UTF_8);
        System.out.println(accept(changed, header, sender.publicKey())); // false
        System.out.println(accept(body, "not a signature", sender.publicKey())); // false
    }
}
```

Three details matter in a real receiver:

- **Verify the bytes that arrived.** Read the raw body and verify it before parsing. JSON that is parsed and written again is not the same bytes.
- **Mind the header size.** A signature is 3379 bytes, which is 4508 characters in base64. Check that your HTTP server and proxies accept a header of that size, or send the signature in the body.
- **A signature does not expire.** To stop an old request from being sent again, put a timestamp or a unique identifier inside the signed body and check it.

## ML-DSA-65 on its own {#ml-dsa-only}

The default is the hybrid signature. Keys for ML-DSA-65 alone exist for data that has to interoperate with keys from pqc-vault 0.1.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import io.github.cjmont.pqcvault.SignatureAlgorithm;
import java.nio.charset.StandardCharsets;

public class MlDsaOnly {
    public static void main(String[] args) {
        KeyPair signer = PqcVault.generateSigningKeypair(SignatureAlgorithm.ML_DSA_65);
        byte[] message = "release 4.2.0".getBytes(StandardCharsets.UTF_8);

        byte[] signature = PqcVault.sign(message, signer.secretKey());
        System.out.println(signer.publicKey().length + " " + signature.length); // 1958 3315
        System.out.println(PqcVault.verify(message, signature, signer.publicKey())); // true
    }
}
```

`sign` and `verify` read the algorithm from the key, so the same calls work with both kinds of key.

## The ML-DSA primitive of the JDK {#jdk}

The JDK signs with ML-DSA through the `java.security.Signature` class it uses for every other algorithm, from JDK 24 and in the current updates of Java 21 and 17.

```java
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;

public class JdkMlDsa {
    public static void main(String[] args) throws Exception {
        KeyPair signer = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        byte[] message = "release 4.2.0".getBytes(StandardCharsets.UTF_8);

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

That is ML-DSA alone. A signature made this way is not a pqc-vault signature and the two do not verify each other. [Post-quantum cryptography in Java]({{page:java-guide}}) covers the JDK classes.

## Sizes to plan for {#sizes}

| | Public key | Secret key | Signature |
| --- | --- | --- | --- |
| Hybrid (Ed25519 and ML-DSA-65) | 1990 bytes | 70 bytes | 3379 bytes |
| ML-DSA-65 alone | 1958 bytes | 4038 bytes | 3315 bytes |

## Frequently asked questions {#faq}

### How do I sign data with ML-DSA in Java?

On a JDK that includes it, use `KeyPairGenerator.getInstance("ML-DSA-65")` and `Signature.getInstance("ML-DSA")`. On any Java from version 8, add `io.github.cjmont:pqc-vault`, create keys with `PqcVault.generateSigningKeypair()`, sign with `PqcVault.sign(message, secretKey)` and check with `PqcVault.verify(message, signature, publicKey)`. That signature is Ed25519 and ML-DSA-65 together.

### Is ML-DSA the same as Dilithium?

ML-DSA is the standard that came from Dilithium. FIPS 204 changed details of the algorithm, so signatures of the earlier Dilithium versions do not verify as ML-DSA.

### Which Java version has ML-DSA?

JDK 24 added it. Java 21 has it from the update 21.0.13 and Java 17 from the update 17.0.21, both of October 2026. Java 8, Java 11 and earlier updates of 17 and 21 do not have it; a library such as pqc-vault or Bouncy Castle provides it there. [Post-quantum encryption on Java 8, 11, 17 and 21]({{page:java-older}}) shows how to check your runtime.

### Why is an ML-DSA signature so large?

The mathematical problems that resist quantum computers need larger keys and signatures than elliptic curves. An ML-DSA-65 signature is 3309 bytes where Ed25519 needs 64.

### Why sign with Ed25519 and ML-DSA together?

Ed25519 has been studied for many years but a quantum computer breaks it. ML-DSA has no known quantum attack but it is a young standard. With both, a forgery needs both to be broken.

### Does verify throw when a signature is wrong?

No. `PqcVault.verify` returns `false`. It throws only when an argument is not usable, for example a public key that is not a valid key.

## Sources {#sources}

- NIST, [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- OpenJDK, [JEP 497: Quantum-Resistant Module-Lattice-Based Digital Signature Algorithm](https://openjdk.org/jeps/497)
- IETF, [RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)](https://www.rfc-editor.org/rfc/rfc8032)
- [Post-quantum digital signatures: ML-DSA explained]({{page:ml-dsa}})
- [pqc-vault on Maven Central](https://central.sonatype.com/artifact/io.github.cjmont/pqc-vault)
