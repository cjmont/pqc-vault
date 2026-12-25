package io.github.cjmont.pqcvault;

/** An unexpected failure inside the library. */
public final class InternalException extends PqcVaultException {
    private static final long serialVersionUID = 1L;

    /** The value of {@link #code()} for this kind of error. */
    public static final String CODE = "ERR_PQC_INTERNAL";

    InternalException() {
        super(CODE, "internal error");
    }
}
