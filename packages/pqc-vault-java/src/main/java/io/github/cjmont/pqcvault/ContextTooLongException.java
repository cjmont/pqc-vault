package io.github.cjmont.pqcvault;

/** A signing context above 255 bytes. */
public final class ContextTooLongException extends PqcVaultException {
    private static final long serialVersionUID = 1L;

    /** The value of {@link #code()} for this kind of error. */
    public static final String CODE = "ERR_PQC_CONTEXT_TOO_LONG";

    ContextTooLongException() {
        super(CODE, "context too long");
    }
}
