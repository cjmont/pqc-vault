package io.github.cjmont.pqcvault;

/** The system random generator failed. */
public final class RandomnessUnavailableException extends PqcVaultException {
    private static final long serialVersionUID = 1L;

    /** The value of {@link #code()} for this kind of error. */
    public static final String CODE = "ERR_PQC_RANDOMNESS_UNAVAILABLE";

    RandomnessUnavailableException() {
        super(CODE, "system randomness unavailable");
    }
}
