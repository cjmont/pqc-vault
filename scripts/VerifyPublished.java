import io.github.cjmont.pqcvault.DecryptionFailedException;
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import io.github.cjmont.pqcvault.RejectedKeyException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Uses a pqc-vault JAR the way a user would, and checks its version.
 *
 * <p>With the JAR built from the repository or downloaded from Maven Central:
 *
 * <pre>
 * javac -cp pqc-vault-0.2.0.jar -d out scripts/VerifyPublished.java
 * java -cp pqc-vault-0.2.0.jar:out VerifyPublished 0.2.0
 * </pre>
 *
 * <p>It is written for Java 8, the oldest version the library supports, and it
 * loads the native library from inside the JAR, as an application does.
 */
public final class VerifyPublished {
    private VerifyPublished() {}

    private static void check(boolean condition, String what) {
        if (!condition) {
            throw new AssertionError(what);
        }
    }

    private static void mustNotOpen(Runnable attempt) {
        try {
            attempt.run();
        } catch (DecryptionFailedException error) {
            check("ERR_PQC_DECRYPTION_FAILED".equals(error.code()), error.code());
            return;
        }
        throw new AssertionError("a message opened that had to be refused");
    }

    public static void main(String[] arguments) {
        if (arguments.length != 1) {
            System.err.println("usage: java -cp <jar>:<classes> VerifyPublished <version>");
            System.exit(2);
        }
        String expected = arguments[0];
        check(expected.equals(PqcVault.version()), "version " + PqcVault.version());
        check(System.getProperty("pqcvault.library.path") == null, "the library must come from the JAR");

        KeyPair keys = PqcVault.generateKeypair();
        byte[] data = "installed from Maven Central".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "record-42".getBytes(StandardCharsets.UTF_8);

        byte[] sealed = PqcVault.seal(data, keys.publicKey(), aad);
        check(sealed[5] == 2, "suite 2 is the default");
        check(sealed.length == data.length + 1155, "sealed length " + sealed.length);
        check(Arrays.equals(data, PqcVault.open(sealed, keys.secretKey(), aad)), "round trip");
        check(Arrays.equals(keys.publicKey(), PqcVault.publicKeyFromSecret(keys.secretKey())), "public from secret");

        mustNotOpen(() -> PqcVault.open(sealed, keys.secretKey()));
        mustNotOpen(() -> PqcVault.open(sealed, PqcVault.generateKeypair().secretKey(), aad));
        try {
            PqcVault.seal(data, keys.secretKey());
            throw new AssertionError("a secret key was accepted as a public key");
        } catch (RejectedKeyException error) {
            check("ERR_PQC_INVALID_KEY".equals(error.code()), error.code());
        }

        byte[] legacy = PqcVault.sealV1(data, keys.publicKey());
        check(legacy[5] == 1, "sealV1 writes suite 1");
        check(Arrays.equals(data, PqcVault.open(legacy, keys.secretKey())), "legacy round trip");

        KeyPair signer = PqcVault.generateSigningKeypair();
        byte[] purpose = "purpose".getBytes(StandardCharsets.UTF_8);
        byte[] signature = PqcVault.sign(data, signer.secretKey(), purpose);
        check(signature.length == 3379, "signature length " + signature.length);
        check(PqcVault.verify(data, signature, signer.publicKey(), purpose), "valid signature");
        check(!PqcVault.verify(aad, signature, signer.publicKey(), purpose), "another message");
        check(!PqcVault.verify(data, signature, signer.publicKey(), aad), "another context");
        check(!PqcVault.verify(data, signature, signer.publicKey()), "no context");

        System.out.println("pqc-vault " + expected + " works on "
                + System.getProperty("os.name") + " " + System.getProperty("os.arch")
                + ", Java " + System.getProperty("java.version"));
    }
}
