package io.github.cjmont.pqcvault;

/** Not a sealed message: bad magic, version, suite or length. */
public final class InvalidCiphertextException extends PqcVaultException {
    private static final long serialVersionUID = 1L;

    /** The value of {@link #code()} for this kind of error. */
    public static final String CODE = "ERR_PQC_INVALID_CIPHERTEXT";

    InvalidCiphertextException() {
        super(CODE, "invalid ciphertext format");
    }
}
