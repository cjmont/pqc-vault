---
key: java-spring-boot
slug: post-quantum-encryption-spring-boot
requires: maven
headline: Post-quantum encryption in Spring Boot: encrypt database columns
title: Post-quantum encryption in Spring Boot: encrypt JPA columns
description: Encrypt database columns in Spring Boot with X25519 and ML-KEM-768: keys from configuration, a service, a JPA converter and a test, from a project that runs.
tagline: A Spring Boot service that stores personal data encrypted with post-quantum cryptography, file by file.
about: Spring Boot | https://en.wikipedia.org/wiki/Spring_Boot
---

## What you will build {#goal}

A Spring Boot application that stores a customer's bank account number encrypted in the database. The entity works with plain text, the column holds ciphertext, and the service can run with the public key only, so that an instance that writes records cannot read them back.

The encryption is hybrid post-quantum: X25519 and ML-KEM-768 agree on the key and AES-256-GCM encrypts the value. Every file on this page is part of a [sample project in the repository](https://github.com/cjmont/pqc-vault/tree/main/examples/spring-boot) with its own tests. It was run with Spring Boot 4.2.1 and with Spring Boot 3.5.16.

## Step 1: add the dependency {#install}

Next to `spring-boot-starter-data-jpa` in your `pom.xml`:

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>{{version}}</version>
</dependency>
```

With Gradle: `implementation("io.github.cjmont:pqc-vault:{{version}}")`. It is one JAR with no dependencies. It works inside the executable JAR that Spring Boot builds.

## Step 2: create the keys and configure them {#keys}

Create a key pair once, outside the application. This program prints both halves as base64 text:

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.util.Base64;

public class GenerateKeys {
    public static void main(String[] args) {
        KeyPair keys = PqcVault.generateKeypair();
        System.out.println("PQCVAULT_PUBLIC_KEY=" + Base64.getEncoder().encodeToString(keys.publicKey()));
        System.out.println("PQCVAULT_SECRET_KEY=" + Base64.getEncoder().encodeToString(keys.secretKey()));
    }
}
```

Put the two values in your secret manager and give them to the application as environment variables. `application.properties` reads them:

```properties
# Keys as base64 text, from the environment. A service that only writes
# records leaves PQCVAULT_SECRET_KEY unset.
pqcvault.public-key=${PQCVAULT_PUBLIC_KEY}
pqcvault.secret-key=${PQCVAULT_SECRET_KEY:}
```

A record binds the two properties:

```java
package com.example.vault;

import org.springframework.boot.context.properties.ConfigurationProperties;

// The keys as base64 text: pqcvault.public-key and pqcvault.secret-key.
@ConfigurationProperties("pqcvault")
public record VaultProperties(String publicKey, String secretKey) {
}
```

The application class turns the scanning of configuration properties on:

```java
package com.example.vault;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class VaultApplication {
    public static void main(String[] args) {
        SpringApplication.run(VaultApplication.class, args);
    }
}
```

## Step 3: a service that encrypts and decrypts {#service}

One bean holds the keys and does the two operations. It checks the keys when the application starts, so a wrong key stops the deployment instead of failing on the first request.

```java
package com.example.vault;

import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import org.springframework.stereotype.Service;

@Service
public class RecordCipher {
    private final byte[] publicKey;
    private final byte[] secretKey;

    public RecordCipher(VaultProperties properties) {
        this.publicKey = Base64.getDecoder().decode(properties.publicKey());
        // A service that only writes records does not get the secret key.
        String secret = properties.secretKey();
        this.secretKey = secret == null || secret.isEmpty() ? null : Base64.getDecoder().decode(secret);

        // Fail at startup, not on the first request: a key that is not valid throws here.
        PqcVault.seal(new byte[0], publicKey);
        if (secretKey != null && !Arrays.equals(PqcVault.publicKeyFromSecret(secretKey), publicKey)) {
            throw new IllegalStateException("pqcvault.public-key and pqcvault.secret-key are not a pair");
        }
    }

    // The place says where the value belongs, for example "customers/842/note".
    // It is not stored: the value only opens again with the same place.
    public byte[] seal(String text, String place) {
        return PqcVault.seal(text.getBytes(StandardCharsets.UTF_8), publicKey, bytes(place));
    }

    public String open(byte[] sealed, String place) {
        if (secretKey == null) {
            throw new IllegalStateException("this service has no secret key: it writes records and cannot read them");
        }
        return new String(PqcVault.open(sealed, secretKey, bytes(place)), StandardCharsets.UTF_8);
    }

    private static byte[] bytes(String place) {
        return place == null ? null : place.getBytes(StandardCharsets.UTF_8);
    }
}
```

The methods of `PqcVault` are static, thread safe and blocking, so one bean serves every request.

## Step 4: encrypt a column with a JPA converter {#converter}

A JPA attribute converter encrypts on the way to the database and decrypts on the way back. Spring Boot lets Hibernate create the converter as a bean, so it receives `RecordCipher` in its constructor.

```java
package com.example.vault;

import jakarta.persistence.AttributeConverter;
import jakarta.persistence.Converter;

@Converter
public class SealedStringConverter implements AttributeConverter<String, byte[]> {
    private final RecordCipher cipher;

    public SealedStringConverter(RecordCipher cipher) {
        this.cipher = cipher;
    }

    @Override
    public byte[] convertToDatabaseColumn(String value) {
        return value == null ? null : cipher.seal(value, null);
    }

    @Override
    public String convertToEntityAttribute(byte[] column) {
        return column == null ? null : cipher.open(column, null);
    }
}
```

The entity names the converter on the field. The rest of the code reads and writes `iban` as a `String`.

```java
package com.example.vault;

import jakarta.persistence.Column;
import jakarta.persistence.Convert;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;

@Entity
public class Customer {
    @Id
    @GeneratedValue
    private Long id;

    private String name;

    // Stored encrypted: the column holds the text plus 1155 bytes.
    @Convert(converter = SealedStringConverter.class)
    @Column(length = 4096)
    private String iban;

    // Sealed by CustomerNotes, which binds it to this row.
    @Column(length = 8192)
    private byte[] sealedNote;

    protected Customer() {
    }

    public Customer(String name, String iban) {
        this.name = name;
        this.iban = iban;
    }

    public Long getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public String getIban() {
        return iban;
    }

    public byte[] getSealedNote() {
        return sealedNote;
    }

    public void setSealedNote(byte[] sealedNote) {
        this.sealedNote = sealedNote;
    }
}
```

```java
package com.example.vault;

import org.springframework.data.jpa.repository.JpaRepository;

public interface CustomerRepository extends JpaRepository<Customer, Long> {
}
```

Three things to know about an encrypted column:

- **Size.** The column needs the length of the text plus 1155 bytes. A binary column without a length is 255 bytes in many databases, which is too short.
- **No searching.** Every encryption of the same text gives different bytes, so the database cannot filter, sort or index by this column. If you need to find a customer by the value, store a keyed hash of it (an HMAC under a separate key) in another column and search by that.
- **No link to the row.** A converter sees the value and not the row it belongs to, so a sealed value copied to another row still opens there. The next step closes that gap.

## Step 5: bind a value to its row {#bind}

When a value must only be valid in its own row, seal it in a service that knows the identifier and pass the place as associated data.

```java
package com.example.vault;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class CustomerNotes {
    private final CustomerRepository customers;
    private final RecordCipher cipher;

    public CustomerNotes(CustomerRepository customers, RecordCipher cipher) {
        this.customers = customers;
        this.cipher = cipher;
    }

    @Transactional
    public void write(long id, String note) {
        Customer customer = customers.findById(id).orElseThrow();
        customer.setSealedNote(cipher.seal(note, place(id)));
    }

    @Transactional(readOnly = true)
    public String read(long id) {
        Customer customer = customers.findById(id).orElseThrow();
        return cipher.open(customer.getSealedNote(), place(id));
    }

    private static String place(long id) {
        return "customers/" + id + "/note";
    }
}
```

A note copied from customer 1 to customer 2 no longer opens: `open` throws `DecryptionFailedException`, because the place is different.

## Step 6: test it {#test}

The test creates a key pair for itself, so it needs no secrets. It checks what is in the column, not only what the entity returns.

```java
package com.example.vault;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.cjmont.pqcvault.DecryptionFailedException;
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

@SpringBootTest
class VaultApplicationTests {
    private static final KeyPair KEYS = PqcVault.generateKeypair();

    @DynamicPropertySource
    static void keys(DynamicPropertyRegistry registry) {
        registry.add("pqcvault.public-key", () -> Base64.getEncoder().encodeToString(KEYS.publicKey()));
        registry.add("pqcvault.secret-key", () -> Base64.getEncoder().encodeToString(KEYS.secretKey()));
    }

    @Autowired
    CustomerRepository customers;

    @Autowired
    CustomerNotes notes;

    @Autowired
    JdbcTemplate jdbc;

    @Test
    void theColumnIsEncryptedAndReadsBack() {
        String iban = "ES9121000418450200051332";
        Long id = customers.save(new Customer("Ada Lovelace", iban)).getId();

        byte[] stored = jdbc.queryForObject("select iban from customer where id = ?", byte[].class, id);
        assertEquals(iban.length() + PqcVault.SEAL_OVERHEAD, stored.length);
        assertFalse(new String(stored, StandardCharsets.ISO_8859_1).contains(iban));

        assertEquals(iban, customers.findById(id).orElseThrow().getIban());
    }

    @Test
    void aNoteOnlyOpensInItsOwnRow() {
        Long first = customers.save(new Customer("Ada Lovelace", "ES9121000418450200051332")).getId();
        Long second = customers.save(new Customer("Grace Hopper", "ES7921000813610123456789")).getId();

        notes.write(first, "prefers email");
        assertEquals("prefers email", notes.read(first));

        // Somebody copies the sealed note to another customer.
        jdbc.update("update customer set sealed_note = (select sealed_note from customer where id = ?) where id = ?",
                first, second);
        assertThrows(DecryptionFailedException.class, () -> notes.read(second));
    }
}
```

## Running it {#run}

- **Java 24 and newer** print a warning when a library loads native code. Start the application with `--enable-native-access=ALL-UNNAMED`, for example through the `JAVA_TOOL_OPTIONS` environment variable.
- **The executable JAR works as it is.** The native library is read from the nested JAR and unpacked into the temporary directory on the first call.
- **A temporary directory without permission to execute** cannot load a library. Name another directory with `-Dpqcvault.tmpdir=/path`.
- **Containers.** The JAR carries the library for Linux with glibc and with musl, on x64 and arm64, so Debian, Ubuntu and Alpine images work without installing anything.

## Before production {#production}

- **Two kinds of instance.** Services that only write records get `PQCVAULT_PUBLIC_KEY`. Only the service that reads them gets `PQCVAULT_SECRET_KEY`.
- **Never log the values.** Keep keys and decrypted fields out of logs, error messages and `toString()`.
- **Plan the rotation.** Store a key identifier next to the sealed values. [Key rotation in Java]({{page:java-key-rotation}}) shows a complete example.
- **Existing rows.** A column that already holds plain text has to be migrated: read each row, write it back through the converter, then remove the old column.

## Frequently asked questions {#faq}

### How do I encrypt a database column in Spring Boot?

Write a JPA `AttributeConverter<String, byte[]>` that calls `PqcVault.seal` in `convertToDatabaseColumn` and `PqcVault.open` in `convertToEntityAttribute`, and name it on the field with `@Convert`. Give the column the length of the text plus 1155 bytes.

### Can I search or sort by an encrypted column?

No. Each encryption of the same value gives different bytes. For exact lookups, store a keyed hash of the value (an HMAC under a separate key) in another column and query that.

### Where do I store the keys in Spring Boot?

In a secret manager, delivered to the application as environment variables or through your configuration server. Never in `application.properties` in the repository. The public key is not secret, but keeping it in configuration lets you rotate both together.

### Does it work with Spring Boot 3?

Yes. The sample project of this page passes its tests with Spring Boot 4.2.1 and with Spring Boot 3.5.16. Both use the `jakarta.persistence` packages, so the code is the same.

### Does the native library work in a Spring Boot executable JAR and in Docker?

Yes. The library is loaded from the nested JAR, and the JAR carries builds for Linux with glibc and with musl, macOS and Windows, on x64 and arm64.

### Is the data safe against quantum computers?

The key is agreed with X25519 and ML-KEM-768 together, and no quantum attack is known against ML-KEM-768. An attacker has to break both to read a column.

## Sources {#sources}

- [The sample project of this page](https://github.com/cjmont/pqc-vault/tree/main/examples/spring-boot), with its tests
- Spring Boot, [Externalized Configuration](https://docs.spring.io/spring-boot/reference/features/external-config.html)
- Jakarta Persistence, [AttributeConverter](https://jakarta.ee/specifications/persistence/3.2/apidocs/jakarta.persistence/jakarta/persistence/AttributeConverter.html)
- OpenJDK, [JEP 472: Prepare to Restrict the Use of JNI](https://openjdk.org/jeps/472)
- [Post-quantum encryption in Java]({{page:java-tutorial}}): the step-by-step tutorial for the whole library
