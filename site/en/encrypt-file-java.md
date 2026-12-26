---
key: java-file
slug: encrypt-file-java
requires: maven
headline: How to encrypt a file in Java with post-quantum cryptography
title: Encrypt a file in Java with post-quantum cryptography
description: Encrypt and decrypt files in Java with X25519 and ML-KEM-768. A small file in one call, a large file in parts and a signed file, with code for Java 8 or newer.
tagline: From a file on disk to an encrypted copy that only the holder of the secret key can open.
about: Java | https://en.wikipedia.org/wiki/Java_(programming_language)
---

## What you will build {#goal}

Three small Java programs: one that encrypts a file in a single call, one that encrypts a large file in parts without loading it whole, and one that signs a file so that any change to it is detected. The encryption is hybrid post-quantum: X25519 and ML-KEM-768 agree on the key and AES-256-GCM encrypts the content.

Files are a typical target of "harvest now, decrypt later": a backup or an export that is copied today can be kept until a quantum computer exists. [Harvest now, decrypt later]({{page:harvest-now-decrypt-later}}) explains the risk.

## Step 1: add the dependency {#install}

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>{{version}}</version>
</dependency>
```

With Gradle: `implementation("io.github.cjmont:pqc-vault:{{version}}")`. It is one JAR with no dependencies, for Java 8 or newer.

## Step 2: encrypt a file in one call {#small}

For a file that fits in memory, read it, seal it and write the result.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

public class EncryptFile {
    static void encrypt(Path source, Path target, byte[] publicKey) throws IOException {
        byte[] data = Files.readAllBytes(source);
        // The file name is bound to the content: the file only opens under this name.
        byte[] name = source.getFileName().toString().getBytes(StandardCharsets.UTF_8);
        Files.write(target, PqcVault.seal(data, publicKey, name));
    }

    static byte[] decrypt(Path sealed, String originalName, byte[] secretKey) throws IOException {
        return PqcVault.open(Files.readAllBytes(sealed), secretKey, originalName.getBytes(StandardCharsets.UTF_8));
    }

    public static void main(String[] args) throws IOException {
        KeyPair keys = PqcVault.generateKeypair();

        Path directory = Files.createTempDirectory("vault");
        Path report = directory.resolve("report.csv");
        Files.write(report, "id,amount\n1,1000\n2,250\n".getBytes(StandardCharsets.UTF_8));

        Path sealed = directory.resolve("report.csv.sealed");
        encrypt(report, sealed, keys.publicKey());
        System.out.println(Files.size(sealed) - Files.size(report)); // 1155

        byte[] opened = decrypt(sealed, "report.csv", keys.secretKey());
        System.out.println(Arrays.equals(opened, Files.readAllBytes(report))); // true
    }
}
```

The program that encrypts needs only the public key. A backup job, an export or an upload handler can hold it without being able to read what it wrote. The secret key stays with the service that restores or reads the files.

![The bytes of a message sealed by pqc-vault. The fixed overhead is 1155 bytes.](figure:sealed-message)

The encrypted file is 1155 bytes longer than the original, whatever its size. If the file is modified, or opened with another name or another key, `open` throws `DecryptionFailedException` and returns nothing.

## How large can the file be? {#limits}

`seal` and `open` work on arrays in memory. Two limits follow:

- A Java array holds at most about 2 GiB, so that is the ceiling for one call.
- At the peak the content is in memory several times: the data, its copy inside the native library and the sealed result on both sides. Plan for about four times the size of the file.

For files of a few megabytes, one call is the simplest and the right choice. For larger files, encrypt in parts.

## Step 3: encrypt a large file in parts {#large}

pqc-vault has no streaming interface. A large file is split into parts and each part is sealed on its own. What makes this safe is the associated data: each part is sealed with the identifier of the file, its position and the total number of parts, so a part cannot be removed, moved or replaced with a part of another file without `open` failing.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Random;

public class EncryptLargeFile {
    static final int PART = 1 << 20; // 1 MiB of data in each part

    // Where a part belongs: which file, which position, out of how many.
    static byte[] place(String fileId, int index, int total) {
        return (fileId + "/" + index + "/" + total).getBytes(StandardCharsets.UTF_8);
    }

    static void encrypt(Path source, Path target, String fileId, byte[] publicKey) throws IOException {
        int total = (int) Math.max(1, (Files.size(source) + PART - 1) / PART);
        try (InputStream in = Files.newInputStream(source);
                DataOutputStream out = new DataOutputStream(Files.newOutputStream(target))) {
            out.writeInt(total);
            byte[] buffer = new byte[PART];
            for (int index = 0; index < total; index++) {
                int length = fill(in, buffer);
                byte[] sealed = PqcVault.seal(Arrays.copyOf(buffer, length), publicKey, place(fileId, index, total));
                out.writeInt(sealed.length);
                out.write(sealed);
            }
        }
    }

    static void decrypt(Path source, Path target, String fileId, byte[] secretKey) throws IOException {
        try (DataInputStream in = new DataInputStream(Files.newInputStream(source));
                OutputStream out = Files.newOutputStream(target)) {
            int total = in.readInt();
            if (total < 1) {
                throw new IOException("not a file written by encrypt");
            }
            for (int index = 0; index < total; index++) {
                int length = in.readInt();
                if (length < PqcVault.SEAL_OVERHEAD || length > PART + PqcVault.SEAL_OVERHEAD) {
                    throw new IOException("not a file written by encrypt");
                }
                byte[] sealed = new byte[length];
                in.readFully(sealed);
                out.write(PqcVault.open(sealed, secretKey, place(fileId, index, total)));
            }
            if (in.read() != -1) {
                throw new IOException("data after the last part");
            }
        } catch (IOException | RuntimeException error) {
            // Nothing is left behind from a file that did not open completely.
            Files.deleteIfExists(target);
            throw error;
        }
    }

    static int fill(InputStream in, byte[] buffer) throws IOException {
        int filled = 0;
        while (filled < buffer.length) {
            int read = in.read(buffer, filled, buffer.length - filled);
            if (read < 0) {
                break;
            }
            filled += read;
        }
        return filled;
    }

    public static void main(String[] args) throws IOException {
        KeyPair keys = PqcVault.generateKeypair();
        Path directory = Files.createTempDirectory("vault");

        // A file of 2.5 MiB: three parts.
        byte[] content = new byte[5 * PART / 2];
        new Random(7).nextBytes(content);
        Path backup = directory.resolve("backup.bin");
        Files.write(backup, content);

        Path sealed = directory.resolve("backup.bin.sealed");
        encrypt(backup, sealed, "backups/2026-12-25", keys.publicKey());
        System.out.println(Files.size(sealed) - Files.size(backup)); // 3481: 3 parts of 1155 + 4, and 4 more

        Path restored = directory.resolve("restored.bin");
        decrypt(sealed, restored, "backups/2026-12-25", keys.secretKey());
        System.out.println(Arrays.equals(Files.readAllBytes(restored), content)); // true
    }
}
```

Each part costs 1155 bytes and one key agreement, so with parts of 1 MiB the file grows by about 0.1 percent. Memory use stays at a few megabytes whatever the size of the file.

Two things this format does not do. It does not hide the size of the file, and it does not stop someone from replacing the whole file with an older complete copy made under the same identifier. If that matters, put a version or a date in the identifier, as the example does.

## Step 4: sign a file {#sign}

Encryption says who can read a file. A signature says who wrote it and that it has not changed. For a file, sign its SHA-256 digest: the file is read as a stream and the signature is a small separate file.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public class SignFile {
    private static final byte[] CONTEXT = "file-sha256/v1".getBytes(StandardCharsets.UTF_8);

    static byte[] digest(Path file) throws IOException, NoSuchAlgorithmException {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        try (InputStream in = Files.newInputStream(file)) {
            byte[] buffer = new byte[1 << 16];
            for (int read = in.read(buffer); read != -1; read = in.read(buffer)) {
                sha256.update(buffer, 0, read);
            }
        }
        return sha256.digest();
    }

    public static void main(String[] args) throws IOException, NoSuchAlgorithmException {
        KeyPair signer = PqcVault.generateSigningKeypair();

        Path directory = Files.createTempDirectory("vault");
        Path release = directory.resolve("release.zip");
        Files.write(release, "the bytes of the release".getBytes(StandardCharsets.UTF_8));

        // The publisher writes the signature next to the file.
        Path signatureFile = directory.resolve("release.zip.sig");
        Files.write(signatureFile, PqcVault.sign(digest(release), signer.secretKey(), CONTEXT));
        System.out.println(Files.size(signatureFile)); // 3379

        // Whoever downloads both checks them with the publisher's public key.
        byte[] signature = Files.readAllBytes(signatureFile);
        System.out.println(PqcVault.verify(digest(release), signature, signer.publicKey(), CONTEXT)); // true

        Files.write(release, "the bytes of another release".getBytes(StandardCharsets.UTF_8));
        System.out.println(PqcVault.verify(digest(release), signature, signer.publicKey(), CONTEXT)); // false
    }
}
```

The signature is hybrid, Ed25519 and ML-DSA-65 together. [ML-DSA in Java]({{page:java-ml-dsa}}) covers signatures in more detail.

## Before production {#production}

- **Keep the secret key away from the files.** A secret key stored next to the encrypted files protects nothing. Keep it in a secret manager or a key management service.
- **Store a key identifier with each file.** In the file name or in your catalog, so that keys can be rotated. [Key rotation in Java]({{page:java-key-rotation}}) shows how.
- **Delete the original with care.** Encrypting a copy does not remove the plain file. Remove it once the encrypted copy has been verified.
- **Verify a backup by restoring it.** A file that was never opened again is not a backup yet.

## Frequently asked questions {#faq}

### How do I encrypt a file in Java?

Read the file into a byte array, call `PqcVault.seal(data, publicKey, name)` and write the result. To decrypt, call `PqcVault.open(sealed, secretKey, name)`. The key is agreed with X25519 and ML-KEM-768 together and the content is encrypted with AES-256-GCM.

### How do I encrypt a large file in Java?

Split it into parts, for example of 1 MiB, and seal each part with associated data that names the file, the position of the part and the number of parts. The file never has to be in memory whole, and parts cannot be removed or reordered.

### Can I encrypt a file with a password?

Not with pqc-vault. It encrypts to a public key and decrypts with a secret key, and it does not derive keys from passwords. That suits services, where the program that writes a file must not be able to read it back.

### Can another language decrypt the file?

Yes. The pqc-vault packages for Node.js, Python and Rust read the same sealed format, so a file sealed in Java opens there with the same secret key. The layout of the parts in step 3 is this example's own, so the reader has to follow the same layout.

### Is the encrypted file safe against quantum computers?

The key is agreed with X25519 and ML-KEM-768 together, and no quantum attack is known against ML-KEM-768. An attacker has to break both to read the file. AES-256 keeps a wide margin against Grover's algorithm, as [Is AES-256 quantum-safe?]({{page:aes-256-quantum}}) explains.

## Sources {#sources}

- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- NIST, [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- NIST, [SP 800-38D: Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [pqc-vault documentation]({{page:index}}): the full API, sizes and error codes
- [Post-quantum encryption in Java]({{page:java-tutorial}}): the step-by-step tutorial for the whole library
