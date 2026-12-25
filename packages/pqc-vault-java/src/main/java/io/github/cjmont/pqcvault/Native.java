package io.github.cjmont.pqcvault;

/**
 * The native methods, implemented in Rust ({@code crates/pqc-vault-jni}).
 *
 * <p>Every method takes and returns {@code byte[]}. A method that fails returns
 * {@code null} and writes one of the status codes below into the one-element
 * {@code status} array; {@code null} with the status still zero means the JNI
 * layer failed or a panic was caught.
 */
final class Native {
    private Native() {}

    // Status codes. `crates/pqc-vault-jni/src/lib.rs` holds the same table.
    private static final int INVALID_KEY = 1;
    private static final int INVALID_CIPHERTEXT = 2;
    private static final int DECRYPTION_FAILED = 3;
    private static final int MESSAGE_TOO_LARGE = 4;
    private static final int CONTEXT_TOO_LONG = 5;
    private static final int UNSUPPORTED = 6;
    private static final int RANDOMNESS_UNAVAILABLE = 7;

    /** The exception for a status code. Anything unknown is an internal error. */
    static PqcVaultException failure(int status) {
        switch (status) {
            case INVALID_KEY:
                return new RejectedKeyException();
            case INVALID_CIPHERTEXT:
                return new InvalidCiphertextException();
            case DECRYPTION_FAILED:
                return new DecryptionFailedException();
            case MESSAGE_TOO_LARGE:
                return new MessageTooLargeException();
            case CONTEXT_TOO_LONG:
                return new ContextTooLongException();
            case UNSUPPORTED:
                return new UnsupportedKeyTypeException();
            case RANDOMNESS_UNAVAILABLE:
                return new RandomnessUnavailableException();
            default:
                return new InternalException();
        }
    }

    /** Public key length (4 bytes, big endian), public key, secret key. */
    static native byte[] generateKeypair(byte[] status);

    /** Same layout as {@link #generateKeypair}. ML-DSA-65 alone if {@code mlDsaOnly} is not zero. */
    static native byte[] generateSigningKeypair(int mlDsaOnly, byte[] status);

    /** The 0.1.x format if {@code legacyV1} is not zero; {@code aad} must then be empty. */
    static native byte[] seal(byte[] data, byte[] publicKey, byte[] aad, int legacyV1, byte[] status);

    static native byte[] open(byte[] sealed, byte[] secretKey, byte[] aad, byte[] status);

    static native byte[] sign(byte[] message, byte[] secretKey, byte[] context, byte[] status);

    /** 1 valid, 0 invalid, a negated status code for an error. */
    static native int verify(byte[] message, byte[] signature, byte[] publicKey, byte[] context);

    static native byte[] publicKeyFromSecret(byte[] secretKey, byte[] status);

    /** The version of the native library, ASCII. */
    static native byte[] nativeVersion();

    /** Panics inside the library. Exists only in a library built for the tests. */
    static native byte[] panicForTests(byte[] status);
}
