---
key: java-key-rotation
slug: key-rotation-java
requires: maven
headline: Key rotation in Java: key identifiers and re-encryption
title: Key rotation in Java: key identifiers and re-encryption
description: Rotate encryption keys in Java without downtime: a key identifier with each record, writes with the new key, re-encryption in the background, then retire the old key.
tagline: How to change an encryption key while the service keeps running, with a complete Java example.
about: Java | https://en.wikipedia.org/wiki/Java_(programming_language)
---

## What key rotation is {#what}

Rotating a key means that new data is encrypted with a new key and, in time, the old key stops being needed. It limits how much data one key protects and how long a stolen key is useful. It is also how you respond when a key may have been exposed.

Rotation needs one thing from the first day: every encrypted record has to say which key encrypted it. Without that, the only way to change the key is to stop the service and re-encrypt everything at once.

This page shows the pattern with pqc-vault, which encrypts with X25519 and ML-KEM-768 together. The pattern is the same with any encryption library.

## Step 1: add the dependency {#install}

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>{{version}}</version>
</dependency>
```

With Gradle: `implementation("io.github.cjmont:pqc-vault:{{version}}")`. It is one JAR with no dependencies, for Java 8 or newer.

## Step 2: store a key identifier with each record {#identifier}

A key identifier is a short name for a key pair, for example the month it was created. It is not secret. It goes in its own column, next to the sealed value:

| id | iban_key_id | iban_sealed |
| --- | --- | --- |
| 1 | 2026-01 | (bytes) |
| 2 | 2026-01 | (bytes) |
| 3 | 2027-01 | (bytes) |

To read a row, the service looks up the secret key that the row names. To write, it uses the key that is current.

## Step 3: rotate without stopping {#rotate}

The program below is the whole life of a rotation, with a list in memory in place of a table: write with the first key, add a second key, keep reading the old rows, re-encrypt them and retire the first key.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class RotateKeys {
    // A row of the table: where the value belongs, which key sealed it, and the sealed value.
    static final class Row {
        final String place;
        String keyId;
        byte[] sealed;

        Row(String place, String keyId, byte[] sealed) {
            this.place = place;
            this.keyId = keyId;
            this.sealed = sealed;
        }
    }

    static final Map<String, byte[]> publicKeys = new HashMap<>();
    static final Map<String, byte[]> secretKeys = new HashMap<>();
    static String current;

    static void addKey(String keyId) {
        KeyPair keys = PqcVault.generateKeypair();
        publicKeys.put(keyId, keys.publicKey());
        secretKeys.put(keyId, keys.secretKey());
        current = keyId;
    }

    // New data is always sealed with the current key.
    static Row write(String place, String text) {
        byte[] sealed = PqcVault.seal(
                text.getBytes(StandardCharsets.UTF_8),
                publicKeys.get(current),
                place.getBytes(StandardCharsets.UTF_8));
        return new Row(place, current, sealed);
    }

    // A row is opened with the key it names.
    static String read(Row row) {
        byte[] secretKey = secretKeys.get(row.keyId);
        if (secretKey == null) {
            throw new IllegalStateException("the key " + row.keyId + " is not available");
        }
        byte[] opened = PqcVault.open(row.sealed, secretKey, row.place.getBytes(StandardCharsets.UTF_8));
        return new String(opened, StandardCharsets.UTF_8);
    }

    // Opens with the old key and seals again with the current one.
    static void reseal(Row row) {
        if (!row.keyId.equals(current)) {
            Row fresh = write(row.place, read(row));
            row.keyId = fresh.keyId;
            row.sealed = fresh.sealed;
        }
    }

    public static void main(String[] args) {
        List<Row> table = new ArrayList<>();

        addKey("2026-01");
        table.add(write("customers/1/iban", "ES9121000418450200051332"));
        table.add(write("customers/2/iban", "ES7921000813610123456789"));

        // Rotation day. New rows use the new key and old rows still open.
        addKey("2027-01");
        table.add(write("customers/3/iban", "ES1000492352082414205416"));
        System.out.println(table.get(0).keyId + " " + read(table.get(0))); // 2026-01 ES9121000418450200051332
        System.out.println(table.get(2).keyId); // 2027-01

        // In the background, at any pace: re-encrypt the rows of the old key.
        for (Row row : table) {
            reseal(row);
        }
        System.out.println(table.get(0).keyId + " " + read(table.get(0))); // 2027-01 ES9121000418450200051332

        // When no row names the old key, retire it and overwrite the secret half.
        publicKeys.remove("2026-01");
        Arrays.fill(secretKeys.remove("2026-01"), (byte) 0);
        System.out.println(secretKeys.keySet()); // [2027-01]
        System.out.println(read(table.get(1))); // ES7921000813610123456789
    }
}
```

In a real service the two maps come from a secret manager and the table is a database, but the steps are these four:

1. **Add the new key** to every instance, first as a key that can be read and then as the current one. An instance that does not know the new key yet cannot read rows written by one that does.
2. **Write with the new key.** From that moment no new data depends on the old key.
3. **Re-encrypt the old rows** in batches. Each row is opened and sealed again, and its identifier is updated in the same transaction.
4. **Retire the old key** once a query confirms that no row names it.

## What re-encryption does and does not protect {#limits}

Re-encrypting protects the rows in the database from now on: someone who obtains the old key later finds nothing there that it opens.

It does not reach copies that already exist. A backup taken before the rotation, or a copy an attacker already made, still opens with the old key. That has two consequences:

- **Destroy the old secret key** when nothing needs it. That is what makes old copies unreadable.
- **Check your backups first.** A backup sealed under a key that was destroyed cannot be restored. Keep the old key for as long as you need the backups that depend on it, or re-encrypt those too.

The same reasoning is behind post-quantum migration. Data that was encrypted with a classical key exchange and copied stays exposed to a future quantum computer, however the database is re-encrypted later. The sooner new data is written with a hybrid key, the less of it is in that position. [Post-quantum migration]({{page:migration}}) covers the deadlines and the steps.

## Rotating signing keys {#signing}

A signing key rotates the same way, with one difference: old signatures have to keep verifying. The message carries the identifier of the key that signed it and the verifier keeps the public keys it still accepts.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

public class RotateSigningKeys {
    // The public keys the verifier accepts, by identifier.
    static final Map<String, byte[]> accepted = new HashMap<>();

    static boolean verify(String keyId, byte[] message, byte[] signature) {
        byte[] publicKey = accepted.get(keyId);
        return publicKey != null && PqcVault.verify(message, signature, publicKey);
    }

    public static void main(String[] args) {
        byte[] message = "invoice 2291 total 480.00".getBytes(StandardCharsets.UTF_8);

        KeyPair first = PqcVault.generateSigningKeypair();
        accepted.put("signing-2026", first.publicKey());
        byte[] oldSignature = PqcVault.sign(message, first.secretKey());

        // Rotation: the signer switches to a new key. The verifier accepts both for a while.
        KeyPair second = PqcVault.generateSigningKeypair();
        accepted.put("signing-2027", second.publicKey());
        byte[] newSignature = PqcVault.sign(message, second.secretKey());

        System.out.println(verify("signing-2026", message, oldSignature)); // true
        System.out.println(verify("signing-2027", message, newSignature)); // true

        // When signatures of the old key should no longer be accepted, remove it.
        accepted.remove("signing-2026");
        System.out.println(verify("signing-2026", message, oldSignature)); // false
    }
}
```

The signer destroys the old secret key as soon as it switches. The verifier decides how long it still accepts the old public key.

## Before production {#production}

- **Decide the identifier scheme once.** A date or a counter is enough. Never reuse an identifier for a different key.
- **Keep keys out of the database** that holds the data. A secret manager or a key management service holds them, and gives each service only what it needs.
- **Give writers the public key only.** A service that only writes never needs a secret key, before or after a rotation.
- **Rehearse a rotation** before you need one. The first rotation done under pressure is the one that goes wrong.
- **Rotate at once on suspicion.** If a secret key may have been exposed, rotate and re-encrypt immediately, and treat data that was readable with that key as disclosed.

## Frequently asked questions {#faq}

### How do I rotate an encryption key in Java?

Store a key identifier next to each encrypted record. Add the new key pair, encrypt new data with it, keep decrypting old records with the key they name, re-encrypt them in the background and retire the old key when no record names it.

### Do I have to re-encrypt everything when I rotate?

Not at once. New data uses the new key from the first moment, and old records can be re-encrypted in batches while the service runs. The old key is needed until the last of them is done.

### How often should encryption keys be rotated?

There is no single number. Set a period in your security policy and rotate earlier whenever a key may have been exposed or someone who had access to it leaves. NIST SP 800-57 discusses how long a key should be in use.

### Does rotating keys protect data that was already copied?

No. A copy made before the rotation still opens with the old key. Destroying the old secret key is what protects those copies, once nothing legitimate depends on it.

### Can I rotate without downtime?

Yes. Deploy the new key to every instance as readable first, make it the current key second, and re-encrypt in the background. At no point is there a record that the running instances cannot read.

## Sources {#sources}

- NIST, [SP 800-57 Part 1 Rev. 5: Recommendation for Key Management](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- [pqc-vault documentation]({{page:index}}): the full API, sizes and error codes
- [Post-quantum encryption in Java]({{page:java-tutorial}}): the step-by-step tutorial for the whole library
