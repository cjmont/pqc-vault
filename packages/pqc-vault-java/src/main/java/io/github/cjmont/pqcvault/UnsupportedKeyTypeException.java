package io.github.cjmont.pqcvault;

/** The operation is not available for this key type. */
public final class UnsupportedKeyTypeException extends PqcVaultException {
    private static final long serialVersionUID = 1L;

    /** The value of {@link #code()} for this kind of error. */
    public static final String CODE = "ERR_PQC_UNSUPPORTED";

    UnsupportedKeyTypeException() {
        super(CODE, "operation not supported for this key type");
    }
}
