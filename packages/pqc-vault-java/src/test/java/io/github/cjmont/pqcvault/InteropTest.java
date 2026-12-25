package io.github.cjmont.pqcvault;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * Keys, sealed messages and signatures written by the Rust crate and the
 * Node.js package must work here, and the other way round.
 *
 * <p>The vectors are the ones the Rust core tests against ({@code interop.rs}):
 * test-only keys generated with pqc-vault 0.1.4 and 0.2.0. Never use them
 * elsewhere.
 */
class InteropTest {
    private static final Pattern FIELD = Pattern.compile("\"([a-z0-9_]+)\"\\s*:\\s*\"([0-9a-f]*)\"");

    /** The hex fields of a vector file, decoded. */
    private static Map<String, byte[]> load(String name) throws IOException {
        Path file = Paths.get(System.getProperty("pqcvault.repository", "../.."),
                "crates", "pqc-vault-core", "tests", "vectors", name);
        assumeTrue(Files.isRegularFile(file), "not running from the repository");
        Map<String, byte[]> fields = new HashMap<>();
        Matcher field = FIELD.matcher(new String(Files.readAllBytes(file), UTF_8));
        while (field.find()) {
            String hex = field.group(2);
            byte[] value = new byte[hex.length() / 2];
            for (int i = 0; i < value.length; i++) {
                value[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
            }
            fields.put(field.group(1), value);
        }
        assertTrue(fields.size() >= 7, name);
        return fields;
    }

    private static byte[] bytes(String text) {
        return text.getBytes(UTF_8);
    }

    // ---- pqc-vault 0.1.4 ----

    @Test
    void opensWhat014Sealed() throws IOException {
        Map<String, byte[]> v = load("interop-0.1.4.json");
        assertArrayEquals(v.get("message_hex"), PqcVault.open(v.get("sealed"), v.get("kem_secret")));
    }

    @Test
    void verifiesWhat014Signed() throws IOException {
        Map<String, byte[]> v = load("interop-0.1.4.json");
        assertTrue(PqcVault.verify(v.get("message_hex"), v.get("signature"), v.get("sign_public")));
        assertFalse(PqcVault.verify(bytes("something else"), v.get("signature"), v.get("sign_public")));
    }

    @Test
    void sealsToAKeyOf014() throws IOException {
        Map<String, byte[]> v = load("interop-0.1.4.json");
        byte[] sealed = PqcVault.seal(bytes("new build to old key"), v.get("kem_public"));
        assertArrayEquals(bytes("new build to old key"), PqcVault.open(sealed, v.get("kem_secret")));
        byte[] legacy = PqcVault.sealV1(bytes("old format"), v.get("kem_public"));
        assertArrayEquals(bytes("old format"), PqcVault.open(legacy, v.get("kem_secret")));
    }

    @Test
    void signsWithAKeyOf014() throws IOException {
        Map<String, byte[]> v = load("interop-0.1.4.json");
        byte[] signature = PqcVault.sign(bytes("signed here"), v.get("sign_secret"));
        assertTrue(PqcVault.verify(bytes("signed here"), signature, v.get("sign_public")));
    }

    // ---- pqc-vault 0.2.0 ----

    @Test
    void opensWhat020Sealed() throws IOException {
        Map<String, byte[]> v = load("interop-0.2.0.json");
        byte[] secret = v.get("kem_secret");
        byte[] message = v.get("message_hex");
        assertArrayEquals(message, PqcVault.open(v.get("sealed_v2"), secret));
        assertArrayEquals(message, PqcVault.open(v.get("sealed_v1"), secret));
        assertArrayEquals(message, PqcVault.open(v.get("sealed_v2_aad"), secret, v.get("aad_hex")));
    }

    @Test
    void associatedDataOf020MustMatch() throws IOException {
        Map<String, byte[]> v = load("interop-0.2.0.json");
        assertThrows(DecryptionFailedException.class,
                () -> PqcVault.open(v.get("sealed_v2_aad"), v.get("kem_secret")));
        assertThrows(DecryptionFailedException.class,
                () -> PqcVault.open(v.get("sealed_v2"), v.get("kem_secret"), v.get("aad_hex")));
    }

    @Test
    void verifiesWhat020Signed() throws IOException {
        Map<String, byte[]> v = load("interop-0.2.0.json");
        byte[] message = v.get("message_hex");
        byte[] hybridPublic = v.get("hybrid_sign_public");
        assertTrue(PqcVault.verify(message, v.get("hybrid_signature"), hybridPublic));
        assertTrue(PqcVault.verify(message, v.get("hybrid_signature_context"), hybridPublic, v.get("context_hex")));
        assertFalse(PqcVault.verify(message, v.get("hybrid_signature_context"), hybridPublic));
        assertTrue(PqcVault.verify(message, v.get("ml_dsa_signature"), v.get("ml_dsa_sign_public")));
    }

    @Test
    void aSignatureDoesNotVerifyUnderTheOtherScheme() throws IOException {
        Map<String, byte[]> v = load("interop-0.2.0.json");
        byte[] message = v.get("message_hex");
        assertFalse(PqcVault.verify(message, v.get("ml_dsa_signature"), v.get("hybrid_sign_public")));
        assertFalse(PqcVault.verify(message, v.get("hybrid_signature"), v.get("ml_dsa_sign_public")));
    }

    @Test
    void publicKeysOf020AreRecomputed() throws IOException {
        Map<String, byte[]> v = load("interop-0.2.0.json");
        assertArrayEquals(v.get("kem_public"), PqcVault.publicKeyFromSecret(v.get("kem_secret")));
        assertArrayEquals(v.get("hybrid_sign_public"), PqcVault.publicKeyFromSecret(v.get("hybrid_sign_secret")));
    }

    @Test
    void sealsAndSignsWithKeysOf020() throws IOException {
        Map<String, byte[]> v = load("interop-0.2.0.json");
        byte[] sealed = PqcVault.seal(bytes("from java"), v.get("kem_public"), bytes("where"));
        assertArrayEquals(bytes("from java"), PqcVault.open(sealed, v.get("kem_secret"), bytes("where")));
        byte[] signature = PqcVault.sign(bytes("from java"), v.get("hybrid_sign_secret"), bytes("purpose"));
        assertTrue(PqcVault.verify(bytes("from java"), signature, v.get("hybrid_sign_public"), bytes("purpose")));
    }
}
