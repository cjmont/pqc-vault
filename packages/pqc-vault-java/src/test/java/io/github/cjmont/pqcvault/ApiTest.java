package io.github.cjmont.pqcvault;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** The public API: sizes, round trips, options and errors. */
class ApiTest {
    // The same numbers the Node.js package, the Python package and the Rust crate document.
    private static final int KEM_PUBLIC = 1222;
    private static final int KEM_SECRET = 2438;
    private static final int SIGN_PUBLIC = 1990;
    private static final int SIGN_SECRET = 70;
    private static final int SIGNATURE = 3379;

    private static KeyPair kem;
    private static KeyPair signer;
    private static KeyPair mlDsaSigner;

    @BeforeAll
    static void keys() {
        kem = PqcVault.generateKeypair();
        signer = PqcVault.generateSigningKeypair();
        mlDsaSigner = PqcVault.generateSigningKeypair(SignatureAlgorithm.ML_DSA_65);
    }

    private static byte[] bytes(String text) {
        return text.getBytes(UTF_8);
    }

    private static <T extends PqcVaultException> void assertFails(Class<T> kind, String code, Runnable action) {
        T error = assertThrows(kind, action::run);
        assertEquals(code, error.code());
        assertEquals(kind, error.getClass());
    }

    // ---- Version ----

    @Test
    void versionIsTheWorkspaceVersion() throws Exception {
        Path manifest = Paths.get(System.getProperty("pqcvault.repository", "../.."), "Cargo.toml");
        assumeTrue(Files.isRegularFile(manifest), "not running from the repository");
        String workspace = new String(Files.readAllBytes(manifest), UTF_8).split("\\[workspace\\.package\\]")[1];
        Matcher version = Pattern.compile("(?m)^version\\s*=\\s*\"([^\"]+)\"").matcher(workspace);
        assertTrue(version.find());
        assertEquals(version.group(1), PqcVault.version());
    }

    // ---- Keys ----

    @Test
    void keyPairSizes() {
        assertEquals(KEM_PUBLIC, kem.publicKey().length);
        assertEquals(KEM_SECRET, kem.secretKey().length);
        assertEquals(SIGN_PUBLIC, signer.publicKey().length);
        assertEquals(SIGN_SECRET, signer.secretKey().length);
    }

    @Test
    void keyPairsAreFresh() {
        KeyPair first = PqcVault.generateKeypair();
        KeyPair second = PqcVault.generateKeypair();
        assertFalse(Arrays.equals(first.publicKey(), second.publicKey()));
        assertFalse(Arrays.equals(first.secretKey(), second.secretKey()));
    }

    @Test
    void keyPairHandsOutCopies() {
        byte[] secret = kem.secretKey();
        byte[] expected = secret.clone();
        Arrays.fill(secret, (byte) 0);
        assertArrayEquals(expected, kem.secretKey());

        byte[] publicKey = kem.publicKey();
        publicKey[10] ^= 1;
        assertFalse(Arrays.equals(publicKey, kem.publicKey()));
    }

    @Test
    void keyPairTextDoesNotShowTheSecret() {
        String shown = kem.toString() + String.valueOf(kem);
        assertTrue(shown.contains("redacted"));
        assertTrue(shown.contains("1222 bytes"));
        assertFalse(shown.contains(Arrays.toString(kem.secretKey()).substring(0, 20)));
    }

    @Test
    void destroyWipesTheSecretKey() {
        KeyPair pair = PqcVault.generateKeypair();
        assertFalse(pair.isDestroyed());
        byte[] publicKey = pair.publicKey();
        pair.destroy();
        assertTrue(pair.isDestroyed());
        assertThrows(IllegalStateException.class, pair::secretKey);
        assertArrayEquals(publicKey, pair.publicKey());
        pair.destroy();
    }

    @Test
    void publicKeyFromSecret() {
        assertArrayEquals(kem.publicKey(), PqcVault.publicKeyFromSecret(kem.secretKey()));
        assertArrayEquals(signer.publicKey(), PqcVault.publicKeyFromSecret(signer.secretKey()));
        assertFails(UnsupportedKeyTypeException.class, "ERR_PQC_UNSUPPORTED",
                () -> PqcVault.publicKeyFromSecret(mlDsaSigner.secretKey()));
        assertFails(RejectedKeyException.class, "ERR_PQC_INVALID_KEY",
                () -> PqcVault.publicKeyFromSecret(kem.publicKey()));
    }

    // ---- Encryption ----

    @Test
    void sealAndOpen() {
        byte[] data = bytes("customer record");
        byte[] sealed = PqcVault.seal(data, kem.publicKey());
        assertEquals(data.length + PqcVault.SEAL_OVERHEAD, sealed.length);
        assertEquals(1155, PqcVault.SEAL_OVERHEAD);
        assertArrayEquals(data, PqcVault.open(sealed, kem.secretKey()));
    }

    @Test
    void sealingTwiceGivesDifferentMessages() {
        byte[] data = bytes("same data");
        assertFalse(Arrays.equals(PqcVault.seal(data, kem.publicKey()), PqcVault.seal(data, kem.publicKey())));
    }

    @Test
    void emptyAndLargeMessages() {
        byte[] sealedEmpty = PqcVault.seal(new byte[0], kem.publicKey());
        assertEquals(PqcVault.SEAL_OVERHEAD, sealedEmpty.length);
        assertEquals(0, PqcVault.open(sealedEmpty, kem.secretKey()).length);

        byte[] large = new byte[8 * 1024 * 1024 + 3];
        for (int i = 0; i < large.length; i++) {
            large[i] = (byte) (i * 31 + (i >>> 8));
        }
        byte[] sealed = PqcVault.seal(large, kem.publicKey());
        assertArrayEquals(large, PqcVault.open(sealed, kem.secretKey()));
    }

    @Test
    void inputsAreNotModified() {
        byte[] data = bytes("left alone");
        byte[] publicKey = kem.publicKey();
        byte[] secretKey = kem.secretKey();
        byte[] aad = bytes("where");
        byte[] sealed = PqcVault.seal(data, publicKey, aad);
        byte[] sealedCopy = sealed.clone();
        PqcVault.open(sealed, secretKey, aad);
        assertArrayEquals(bytes("left alone"), data);
        assertArrayEquals(kem.publicKey(), publicKey);
        assertArrayEquals(kem.secretKey(), secretKey);
        assertArrayEquals(bytes("where"), aad);
        assertArrayEquals(sealedCopy, sealed);
    }

    @Test
    void associatedDataMustMatch() {
        byte[] data = bytes("iban");
        byte[] sealed = PqcVault.seal(data, kem.publicKey(), bytes("customers/842"));
        assertEquals(data.length + PqcVault.SEAL_OVERHEAD, sealed.length);
        assertArrayEquals(data, PqcVault.open(sealed, kem.secretKey(), bytes("customers/842")));
        assertFails(DecryptionFailedException.class, "ERR_PQC_DECRYPTION_FAILED",
                () -> PqcVault.open(sealed, kem.secretKey(), bytes("customers/843")));
        assertFails(DecryptionFailedException.class, "ERR_PQC_DECRYPTION_FAILED",
                () -> PqcVault.open(sealed, kem.secretKey()));
        byte[] plain = PqcVault.seal(data, kem.publicKey());
        assertFails(DecryptionFailedException.class, "ERR_PQC_DECRYPTION_FAILED",
                () -> PqcVault.open(plain, kem.secretKey(), bytes("customers/842")));
    }

    @Test
    void nullAndEmptyAssociatedDataAreTheSame() {
        byte[] data = bytes("no aad");
        assertArrayEquals(data, PqcVault.open(PqcVault.seal(data, kem.publicKey(), null), kem.secretKey(), new byte[0]));
        assertArrayEquals(data, PqcVault.open(PqcVault.seal(data, kem.publicKey(), new byte[0]), kem.secretKey(), null));
        assertArrayEquals(data, PqcVault.open(PqcVault.seal(data, kem.publicKey()), kem.secretKey()));
    }

    @Test
    void legacyFormat() {
        byte[] data = bytes("for an old reader");
        byte[] legacy = PqcVault.sealV1(data, kem.publicKey());
        byte[] current = PqcVault.seal(data, kem.publicKey());
        assertEquals(current.length, legacy.length);
        // Byte 5 of the header is the suite.
        assertNotEquals(current[5], legacy[5]);
        assertArrayEquals(data, PqcVault.open(legacy, kem.secretKey()));
        assertFails(DecryptionFailedException.class, "ERR_PQC_DECRYPTION_FAILED",
                () -> PqcVault.open(legacy, kem.secretKey(), bytes("aad")));
    }

    @Test
    void wrongKeyAndModifiedMessageFailTheSameWay() {
        byte[] sealed = PqcVault.seal(bytes("secret"), kem.publicKey());
        KeyPair other = PqcVault.generateKeypair();
        DecryptionFailedException wrongKey =
                assertThrows(DecryptionFailedException.class, () -> PqcVault.open(sealed, other.secretKey()));

        for (int index : new int[] {7, 600, 1100, sealed.length - 1}) {
            byte[] modified = sealed.clone();
            modified[index] ^= 1;
            DecryptionFailedException tampered =
                    assertThrows(DecryptionFailedException.class, () -> PqcVault.open(modified, kem.secretKey()));
            assertEquals(wrongKey.getMessage(), tampered.getMessage());
            assertEquals(wrongKey.code(), tampered.code());
        }
        assertEquals("decryption failed", wrongKey.getMessage());
    }

    @Test
    void whatIsNotASealedMessageIsRejected() {
        assertFails(InvalidCiphertextException.class, "ERR_PQC_INVALID_CIPHERTEXT",
                () -> PqcVault.open(bytes("not a sealed message"), kem.secretKey()));
        assertFails(InvalidCiphertextException.class, "ERR_PQC_INVALID_CIPHERTEXT",
                () -> PqcVault.open(new byte[0], kem.secretKey()));
        byte[] sealed = PqcVault.seal(bytes("x"), kem.publicKey());
        assertFails(InvalidCiphertextException.class, "ERR_PQC_INVALID_CIPHERTEXT",
                () -> PqcVault.open(Arrays.copyOf(sealed, sealed.length - 2), kem.secretKey()));
    }

    @Test
    void keysOfTheWrongKindAreRejected() {
        byte[] data = bytes("x");
        assertFails(RejectedKeyException.class, "ERR_PQC_INVALID_KEY", () -> PqcVault.seal(data, kem.secretKey()));
        assertFails(RejectedKeyException.class, "ERR_PQC_INVALID_KEY", () -> PqcVault.seal(data, signer.publicKey()));
        assertFails(RejectedKeyException.class, "ERR_PQC_INVALID_KEY", () -> PqcVault.seal(data, new byte[0]));
        assertFails(RejectedKeyException.class, "ERR_PQC_INVALID_KEY", () -> PqcVault.sealV1(data, new byte[KEM_PUBLIC]));
        byte[] sealed = PqcVault.seal(data, kem.publicKey());
        assertFails(RejectedKeyException.class, "ERR_PQC_INVALID_KEY", () -> PqcVault.open(sealed, kem.publicKey()));
        assertFails(RejectedKeyException.class, "ERR_PQC_INVALID_KEY", () -> PqcVault.sign(data, kem.secretKey()));
        assertFails(RejectedKeyException.class, "ERR_PQC_INVALID_KEY",
                () -> PqcVault.verify(data, new byte[SIGNATURE], kem.publicKey()));
    }

    @Test
    void aPublicKeyThatFailsValidationIsRejected() {
        // After the 6-byte header come the 32 bytes of the X25519 key. All zero
        // is a low-order point; all ones is not a canonical encoding.
        byte[] lowOrder = kem.publicKey();
        Arrays.fill(lowOrder, 6, 38, (byte) 0);
        assertFails(RejectedKeyException.class, "ERR_PQC_INVALID_KEY", () -> PqcVault.seal(bytes("x"), lowOrder));
        assertFails(RejectedKeyException.class, "ERR_PQC_INVALID_KEY", () -> PqcVault.sealV1(bytes("x"), lowOrder));

        byte[] nonCanonical = kem.publicKey();
        Arrays.fill(nonCanonical, 6, 38, (byte) 0xff);
        assertFails(RejectedKeyException.class, "ERR_PQC_INVALID_KEY", () -> PqcVault.seal(bytes("x"), nonCanonical));

        // The rest is the ML-KEM-768 key: a coefficient out of range fails the
        // FIPS 203 input check.
        byte[] badMlKem = kem.publicKey();
        Arrays.fill(badMlKem, 38, 70, (byte) 0xff);
        assertFails(RejectedKeyException.class, "ERR_PQC_INVALID_KEY", () -> PqcVault.seal(bytes("x"), badMlKem));
    }

    // ---- Signatures ----

    @Test
    void signAndVerify() {
        byte[] message = bytes("transfer 1000 EUR");
        byte[] signature = PqcVault.sign(message, signer.secretKey());
        assertEquals(SIGNATURE, signature.length);
        assertTrue(PqcVault.verify(message, signature, signer.publicKey()));
        assertFalse(PqcVault.verify(bytes("transfer 9999 EUR"), signature, signer.publicKey()));
        assertFalse(PqcVault.verify(message, signature, PqcVault.generateSigningKeypair().publicKey()));
    }

    @Test
    void aModifiedOrMalformedSignatureIsInvalidNotAnError() {
        byte[] message = bytes("message");
        byte[] signature = PqcVault.sign(message, signer.secretKey());
        for (int index : new int[] {0, 8, 40, 100, signature.length - 1}) {
            byte[] modified = signature.clone();
            modified[index] ^= 1;
            assertFalse(PqcVault.verify(message, modified, signer.publicKey()), "byte " + index);
        }
        assertFalse(PqcVault.verify(message, new byte[0], signer.publicKey()));
        assertFalse(PqcVault.verify(message, bytes("not a signature"), signer.publicKey()));
        assertFalse(PqcVault.verify(message, Arrays.copyOf(signature, signature.length - 1), signer.publicKey()));
    }

    @Test
    void contextSeparatesPurposes() {
        byte[] message = bytes("user 42");
        byte[] signature = PqcVault.sign(message, signer.secretKey(), bytes("login"));
        assertTrue(PqcVault.verify(message, signature, signer.publicKey(), bytes("login")));
        assertFalse(PqcVault.verify(message, signature, signer.publicKey(), bytes("payment")));
        assertFalse(PqcVault.verify(message, signature, signer.publicKey()));
        assertFalse(PqcVault.verify(message, PqcVault.sign(message, signer.secretKey()), signer.publicKey(), bytes("login")));

        byte[] longest = new byte[PqcVault.MAX_CONTEXT_LENGTH];
        assertTrue(PqcVault.verify(message, PqcVault.sign(message, signer.secretKey(), longest), signer.publicKey(), longest));
        assertFails(ContextTooLongException.class, "ERR_PQC_CONTEXT_TOO_LONG",
                () -> PqcVault.sign(message, signer.secretKey(), new byte[PqcVault.MAX_CONTEXT_LENGTH + 1]));
    }

    @Test
    void mlDsaOnlyKeys() {
        byte[] message = bytes("for an old verifier");
        byte[] signature = PqcVault.sign(message, mlDsaSigner.secretKey());
        assertNotEquals(SIGNATURE, signature.length);
        assertTrue(PqcVault.verify(message, signature, mlDsaSigner.publicKey()));
        assertFalse(PqcVault.verify(message, signature, signer.publicKey()));
        assertFalse(PqcVault.verify(message, PqcVault.sign(message, signer.secretKey()), mlDsaSigner.publicKey()));
        assertFails(UnsupportedKeyTypeException.class, "ERR_PQC_UNSUPPORTED",
                () -> PqcVault.sign(message, mlDsaSigner.secretKey(), bytes("login")));
    }

    // ---- Arguments and errors ----

    @Test
    void nullArgumentsAreNamed() {
        byte[] x = bytes("x");
        assertEquals("data", assertThrows(NullPointerException.class, () -> PqcVault.seal(null, x)).getMessage());
        assertEquals("publicKey", assertThrows(NullPointerException.class, () -> PqcVault.seal(x, null)).getMessage());
        assertEquals("data", assertThrows(NullPointerException.class, () -> PqcVault.sealV1(null, x)).getMessage());
        assertEquals("sealed", assertThrows(NullPointerException.class, () -> PqcVault.open(null, x)).getMessage());
        assertEquals("secretKey", assertThrows(NullPointerException.class, () -> PqcVault.open(x, null)).getMessage());
        assertEquals("message", assertThrows(NullPointerException.class, () -> PqcVault.sign(null, x)).getMessage());
        assertEquals("secretKey", assertThrows(NullPointerException.class, () -> PqcVault.sign(x, null)).getMessage());
        assertEquals("message", assertThrows(NullPointerException.class, () -> PqcVault.verify(null, x, x)).getMessage());
        assertEquals("signature", assertThrows(NullPointerException.class, () -> PqcVault.verify(x, null, x)).getMessage());
        assertEquals("publicKey", assertThrows(NullPointerException.class, () -> PqcVault.verify(x, x, null)).getMessage());
        assertEquals("secretKey",
                assertThrows(NullPointerException.class, () -> PqcVault.publicKeyFromSecret(null)).getMessage());
        assertEquals("algorithm",
                assertThrows(NullPointerException.class, () -> PqcVault.generateSigningKeypair(null)).getMessage());
    }

    @Test
    void everyErrorIsAPqcVaultExceptionWithItsCode() {
        PqcVaultException error =
                assertThrows(PqcVaultException.class, () -> PqcVault.open(new byte[3], kem.secretKey()));
        assertEquals(InvalidCiphertextException.CODE, error.code());
        assertEquals("invalid ciphertext format", error.getMessage());
        assertTrue(error instanceof RuntimeException);

        String[][] expected = {
            {RejectedKeyException.CODE, "ERR_PQC_INVALID_KEY"},
            {InvalidCiphertextException.CODE, "ERR_PQC_INVALID_CIPHERTEXT"},
            {DecryptionFailedException.CODE, "ERR_PQC_DECRYPTION_FAILED"},
            {MessageTooLargeException.CODE, "ERR_PQC_MESSAGE_TOO_LARGE"},
            {ContextTooLongException.CODE, "ERR_PQC_CONTEXT_TOO_LONG"},
            {UnsupportedKeyTypeException.CODE, "ERR_PQC_UNSUPPORTED"},
            {RandomnessUnavailableException.CODE, "ERR_PQC_RANDOMNESS_UNAVAILABLE"},
            {InternalException.CODE, "ERR_PQC_INTERNAL"},
        };
        for (String[] pair : expected) {
            assertEquals(pair[1], pair[0]);
        }
        for (int status = 1; status <= 7; status++) {
            assertNotEquals(InternalException.class, Native.failure(status).getClass(), "status " + status);
        }
        for (int status : new int[] {0, 8, 9, -1, 127, -128}) {
            assertEquals(InternalException.class, Native.failure(status).getClass(), "status " + status);
        }
    }

    @Test
    void aPanicInTheLibraryIsAnInternalError() {
        byte[] result;
        byte[] status = new byte[1];
        try {
            result = Native.panicForTests(status);
        } catch (UnsatisfiedLinkError notATestBuild) {
            assumeTrue(false, "this native library was built without the test hook");
            return;
        }
        assertEquals(null, result);
        assertEquals(0, status[0]);
        assertEquals(InternalException.class, Native.failure(status[0]).getClass());
        // The library still works after a panic.
        assertArrayEquals(bytes("after"), PqcVault.open(PqcVault.seal(bytes("after"), kem.publicKey()), kem.secretKey()));
    }

    // ---- Threads ----

    @Test
    void manyThreadsAtOnce() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Future<Boolean>> results = new ArrayList<>();
            for (int task = 0; task < 64; task++) {
                final byte[] data = bytes("record " + task);
                results.add(pool.submit((Callable<Boolean>) () -> {
                    byte[] sealed = PqcVault.seal(data, kem.publicKey(), data);
                    byte[] signature = PqcVault.sign(sealed, signer.secretKey());
                    return Arrays.equals(data, PqcVault.open(sealed, kem.secretKey(), data))
                            && PqcVault.verify(sealed, signature, signer.publicKey());
                }));
            }
            for (Future<Boolean> result : results) {
                assertTrue(result.get());
            }
        } finally {
            pool.shutdownNow();
        }
    }
}
