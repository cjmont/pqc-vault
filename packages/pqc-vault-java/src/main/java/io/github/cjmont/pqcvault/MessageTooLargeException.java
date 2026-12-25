package io.github.cjmont.pqcvault;

/** More data than one sealed message, or one Java array, can carry. */
public final class MessageTooLargeException extends PqcVaultException {
    private static final long serialVersionUID = 1L;

    /** The value of {@link #code()} for this kind of error. */
    public static final String CODE = "ERR_PQC_MESSAGE_TOO_LARGE";

    MessageTooLargeException() {
        super(CODE, "message too large");
    }
}
