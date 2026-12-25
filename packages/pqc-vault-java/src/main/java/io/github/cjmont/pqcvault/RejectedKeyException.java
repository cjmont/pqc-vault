package io.github.cjmont.pqcvault;

/** Not a key of the expected kind, or key material that fails validation. */
public final class RejectedKeyException extends PqcVaultException {
    private static final long serialVersionUID = 1L;

    /** The value of {@link #code()} for this kind of error. */
    public static final String CODE = "ERR_PQC_INVALID_KEY";

    RejectedKeyException() {
        super(CODE, "invalid key");
    }
}
