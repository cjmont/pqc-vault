package io.github.cjmont.pqcvault;

import java.io.IOException;
import java.util.Arrays;
import java.util.Objects;

/**
 * Hybrid post-quantum encryption and signatures.
 *
 * <p>Encryption ({@link #seal seal} and {@link #open open}) combines X25519
 * with ML-KEM-768 and encrypts with AES-256-GCM. Signatures ({@link #sign sign}
 * and {@link #verify verify}) combine Ed25519 with ML-DSA-65. Keys, sealed
 * messages and signatures are versioned, self-describing {@code byte[]}, the
 * same bytes the Node.js package, the Python package and the Rust crate use.
 *
 * <p>Every method is thread safe and blocks while it works. Inputs are never
 * modified. A {@code null} argument is a {@link NullPointerException}, except
 * where a parameter says {@code null} is allowed.
 *
 * <p>The first call loads the native library; if that fails, this and every
 * later call throws {@link UnsatisfiedLinkError} with the reason.
 */
public final class PqcVault {
    private PqcVault() {}

    /** How many bytes longer a sealed message is than its data. */
    public static final int SEAL_OVERHEAD = 1155;

    /** The longest signing context, in bytes. */
    public static final int MAX_CONTEXT_LENGTH = 255;

    private static final byte[] NONE = new byte[0];

    /** A native call that reports failure through {@code status}. */
    private interface Operation {
        byte[] run(byte[] status);
    }

    private static byte[] call(Operation operation) {
        NativeLibrary.ensureLoaded();
        byte[] status = new byte[1];
        byte[] result = operation.run(status);
        if (result == null) {
            throw Native.failure(status[0]);
        }
        return result;
    }

    private static byte[] orNone(byte[] optional) {
        return optional == null ? NONE : optional;
    }

    /** Splits what the library returns for a key pair, then overwrites it. */
    private static KeyPair keyPair(byte[] joined) {
        try {
            if (joined.length < 4) {
                throw new InternalException();
            }
            int publicLength = ((joined[0] & 0xff) << 24)
                    | ((joined[1] & 0xff) << 16)
                    | ((joined[2] & 0xff) << 8)
                    | (joined[3] & 0xff);
            if (publicLength <= 0 || publicLength >= joined.length - 4) {
                throw new InternalException();
            }
            return new KeyPair(
                    Arrays.copyOfRange(joined, 4, 4 + publicLength),
                    Arrays.copyOfRange(joined, 4 + publicLength, joined.length));
        } finally {
            Arrays.fill(joined, (byte) 0);
        }
    }

    // ---- Encryption (X25519 + ML-KEM-768) ----

    /**
     * Generates a fresh hybrid encryption key pair (X25519 + ML-KEM-768).
     *
     * @return a public key of 1222 bytes and a secret key of 2438 bytes
     * @throws RandomnessUnavailableException if the system random generator fails
     */
    public static KeyPair generateKeypair() {
        return keyPair(call(Native::generateKeypair));
    }

    /**
     * Encrypts {@code data} for the holder of {@code publicKey}.
     *
     * <p>Internally: an ephemeral X25519 exchange and an ML-KEM-768
     * encapsulation, combined with HKDF-SHA256, then AES-256-GCM over the
     * data. The result is {@value #SEAL_OVERHEAD} bytes longer than
     * {@code data}.
     *
     * @param data what to encrypt; may be empty
     * @param publicKey the recipient's encryption public key
     * @return the sealed message
     * @throws RejectedKeyException if the public key is malformed or fails
     *     validation (an ML-KEM key that fails the FIPS 203 input check, a
     *     low-order or non-canonical X25519 key)
     * @throws MessageTooLargeException if the sealed message would not fit in a
     *     Java array
     */
    public static byte[] seal(byte[] data, byte[] publicKey) {
        return seal(data, publicKey, null);
    }

    /**
     * Encrypts {@code data} for the holder of {@code publicKey}, bound to
     * associated data.
     *
     * <p>{@code aad} is authenticated together with the message but is neither
     * encrypted nor stored in it: {@link #open(byte[], byte[], byte[]) open}
     * must be given the same bytes. Use it to tie a sealed record to where it
     * belongs (a tenant, a table, a row), so a record moved elsewhere fails to
     * open.
     *
     * @param data what to encrypt; may be empty
     * @param publicKey the recipient's encryption public key
     * @param aad associated data; {@code null} or empty for none
     * @return the sealed message
     * @throws RejectedKeyException if the public key is malformed or fails validation
     * @throws MessageTooLargeException if the sealed message would not fit in a
     *     Java array
     */
    public static byte[] seal(byte[] data, byte[] publicKey, byte[] aad) {
        Objects.requireNonNull(data, "data");
        Objects.requireNonNull(publicKey, "publicKey");
        byte[] associated = orNone(aad);
        return call(status -> Native.seal(data, publicKey, associated, 0, status));
    }

    /**
     * Encrypts {@code data} in the format of pqc-vault 0.1.x.
     *
     * <p>Use it only while readers older than 0.2.0 are still deployed. This
     * format does not bind the recipient's public key and cannot carry
     * associated data.
     *
     * @param data what to encrypt; may be empty
     * @param publicKey the recipient's encryption public key
     * @return the sealed message, in the 0.1.x format
     * @throws RejectedKeyException if the public key is malformed or fails validation
     * @throws MessageTooLargeException if the sealed message would not fit in a
     *     Java array
     */
    public static byte[] sealV1(byte[] data, byte[] publicKey) {
        Objects.requireNonNull(data, "data");
        Objects.requireNonNull(publicKey, "publicKey");
        return call(status -> Native.seal(data, publicKey, NONE, 1, status));
    }

    /**
     * Decrypts a sealed message that carries no associated data.
     *
     * <p>Opens both the current format and the one written by pqc-vault 0.1.x.
     *
     * @param sealed a message produced by {@code seal}
     * @param secretKey the recipient's encryption secret key
     * @return the data
     * @throws DecryptionFailedException on any cryptographic failure: a wrong
     *     key, a modified message, or a message sealed with associated data.
     *     The cause is not distinguished.
     * @throws InvalidCiphertextException if the bytes are not a sealed message
     * @throws RejectedKeyException if the secret key is malformed
     */
    public static byte[] open(byte[] sealed, byte[] secretKey) {
        return open(sealed, secretKey, null);
    }

    /**
     * Decrypts a sealed message, checking its associated data.
     *
     * @param sealed a message produced by {@code seal}
     * @param secretKey the recipient's encryption secret key
     * @param aad the associated data the message was sealed with; {@code null}
     *     or empty for none
     * @return the data
     * @throws DecryptionFailedException on any cryptographic failure: a wrong
     *     key, a modified message, or different associated data. The cause is
     *     not distinguished.
     * @throws InvalidCiphertextException if the bytes are not a sealed message
     * @throws RejectedKeyException if the secret key is malformed
     */
    public static byte[] open(byte[] sealed, byte[] secretKey, byte[] aad) {
        Objects.requireNonNull(sealed, "sealed");
        Objects.requireNonNull(secretKey, "secretKey");
        byte[] associated = orNone(aad);
        return call(status -> Native.open(sealed, secretKey, associated, status));
    }

    // ---- Signatures (Ed25519 + ML-DSA-65) ----

    /**
     * Generates a fresh hybrid signing key pair (Ed25519 + ML-DSA-65).
     *
     * @return a public key of 1990 bytes and a secret key of 70 bytes
     * @throws RandomnessUnavailableException if the system random generator fails
     */
    public static KeyPair generateSigningKeypair() {
        return generateSigningKeypair(SignatureAlgorithm.HYBRID);
    }

    /**
     * Generates a fresh signing key pair of the given scheme.
     *
     * @param algorithm {@link SignatureAlgorithm#HYBRID}, or
     *     {@link SignatureAlgorithm#ML_DSA_65} for verifiers older than 0.2.0
     * @return the key pair
     * @throws RandomnessUnavailableException if the system random generator fails
     */
    public static KeyPair generateSigningKeypair(SignatureAlgorithm algorithm) {
        Objects.requireNonNull(algorithm, "algorithm");
        int mlDsaOnly = algorithm == SignatureAlgorithm.ML_DSA_65 ? 1 : 0;
        return keyPair(call(status -> Native.generateSigningKeypair(mlDsaOnly, status)));
    }

    /**
     * Signs {@code message}.
     *
     * <p>The scheme follows the key: a hybrid key gives a hybrid signature
     * (3379 bytes), an ML-DSA-65 key gives the 0.1.x signature.
     *
     * @param message what to sign; may be empty
     * @param secretKey a signing secret key
     * @return the signature
     * @throws RejectedKeyException if the secret key is malformed
     */
    public static byte[] sign(byte[] message, byte[] secretKey) {
        return sign(message, secretKey, null);
    }

    /**
     * Signs {@code message} for a stated purpose.
     *
     * <p>{@code context} says what the signature is for (for example
     * {@code "login"}). A signature only verifies under the context it was made
     * with, so it cannot be replayed for another purpose.
     *
     * @param message what to sign; may be empty
     * @param secretKey a signing secret key; a context needs a hybrid key
     * @param context at most {@value #MAX_CONTEXT_LENGTH} bytes; {@code null}
     *     or empty for none
     * @return the signature
     * @throws RejectedKeyException if the secret key is malformed
     * @throws ContextTooLongException if the context is longer than
     *     {@value #MAX_CONTEXT_LENGTH} bytes
     * @throws UnsupportedKeyTypeException if a context is given with an
     *     ML-DSA-65 key
     */
    public static byte[] sign(byte[] message, byte[] secretKey, byte[] context) {
        Objects.requireNonNull(message, "message");
        Objects.requireNonNull(secretKey, "secretKey");
        byte[] purpose = orNone(context);
        return call(status -> Native.sign(message, secretKey, purpose, status));
    }

    /**
     * Whether {@code signature} is valid for {@code message} under
     * {@code publicKey}, with no context.
     *
     * <p>Always check the result. A malformed signature or a different message
     * gives {@code false}.
     *
     * @param message the signed message
     * @param signature the signature to check
     * @param publicKey the signer's public key
     * @return {@code true} only for a valid signature
     * @throws RejectedKeyException if the public key is malformed
     */
    public static boolean verify(byte[] message, byte[] signature, byte[] publicKey) {
        return verify(message, signature, publicKey, null);
    }

    /**
     * Whether {@code signature} is valid for {@code message} under
     * {@code publicKey} and {@code context}.
     *
     * <p>Always check the result. A malformed signature, a different message or
     * a different context give {@code false}.
     *
     * @param message the signed message
     * @param signature the signature to check
     * @param publicKey the signer's public key
     * @param context the context the signature was made with; {@code null} or
     *     empty for none
     * @return {@code true} only for a valid signature
     * @throws RejectedKeyException if the public key is malformed
     */
    public static boolean verify(byte[] message, byte[] signature, byte[] publicKey, byte[] context) {
        Objects.requireNonNull(message, "message");
        Objects.requireNonNull(signature, "signature");
        Objects.requireNonNull(publicKey, "publicKey");
        NativeLibrary.ensureLoaded();
        int verdict = Native.verify(message, signature, publicKey, orNone(context));
        if (verdict == 1) {
            return true;
        }
        if (verdict == 0) {
            return false;
        }
        throw Native.failure(-verdict);
    }

    // ---- Keys ----

    /**
     * Recomputes the public key that belongs to a secret key.
     *
     * <p>Works for encryption secret keys and hybrid signing secret keys. Use
     * it to recover a lost public key, or to check that a public key really
     * pairs with a secret key you hold.
     *
     * @param secretKey an encryption secret key or a hybrid signing secret key
     * @return the public key
     * @throws RejectedKeyException if the secret key is malformed
     * @throws UnsupportedKeyTypeException for an ML-DSA-65 signing key, whose
     *     public key cannot be recomputed from the secret key
     */
    public static byte[] publicKeyFromSecret(byte[] secretKey) {
        Objects.requireNonNull(secretKey, "secretKey");
        return call(status -> Native.publicKeyFromSecret(secretKey, status));
    }

    /**
     * The version of this library, for example {@code 0.2.0}. The Node.js
     * package, the Python package and the Rust crate of the same version write
     * the same formats.
     *
     * @return the version
     */
    public static String version() {
        try {
            return NativeLibrary.version();
        } catch (IOException error) {
            throw new IllegalStateException(error.getMessage(), error);
        }
    }
}
