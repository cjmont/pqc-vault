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
