package io.github.cjmont.pqcvault;

/** Wrong key, modified message, or associated data that does not match. The cause is deliberately not distinguished. */
public final class DecryptionFailedException extends PqcVaultException {
    private static final long serialVersionUID = 1L;

    /** The value of {@link #code()} for this kind of error. */
    public static final String CODE = "ERR_PQC_DECRYPTION_FAILED";

    DecryptionFailedException() {
        super(CODE, "decryption failed");
    }
}
