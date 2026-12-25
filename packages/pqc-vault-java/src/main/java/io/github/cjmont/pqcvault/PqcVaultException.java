package io.github.cjmont.pqcvault;

/**
 * Base class of every error pqc-vault reports. Catch it to handle them all;
 * catch a subclass, or read {@link #code()}, to tell them apart.
 *
 * <p>The messages are fixed and generic. They never contain key material or
 * data, and a failed decryption never says why it failed.
 */
public class PqcVaultException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    /** The stable identifier of this kind of error. */
    private final String code;

    PqcVaultException(String code, String message) {
        super(message);
        this.code = code;
    }

    /**
     * The stable identifier of this kind of error, for example
     * {@code ERR_PQC_DECRYPTION_FAILED}. The Node.js and Python packages use
     * the same strings.
     *
     * @return the error code
     */
    public String code() {
        return code;
    }
}
