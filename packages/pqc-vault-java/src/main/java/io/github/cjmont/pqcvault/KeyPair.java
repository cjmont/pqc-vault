package io.github.cjmont.pqcvault;

import java.util.Arrays;

/**
 * A key pair. Both keys are self-describing binary blobs.
 *
 * <p>The accessors return copies. {@link #destroy()} overwrites the secret key
 * this object holds; a copy handed out earlier is the caller's to overwrite
 * ({@code Arrays.fill(secretKey, (byte) 0)}). The JVM may have moved or copied
 * the array in the meantime, so wiping reduces how long a secret stays in
 * memory and does not guarantee its removal.
 */
public final class KeyPair {
    private final byte[] publicKey;
    private final byte[] secretKey;
    private volatile boolean destroyed;

    KeyPair(byte[] publicKey, byte[] secretKey) {
        this.publicKey = publicKey;
        this.secretKey = secretKey;
    }

    /**
     * The public key, safe to share.
     *
     * @return a copy of the public key
     */
    public byte[] publicKey() {
        return publicKey.clone();
    }

    /**
     * The secret key. Keep it secret.
     *
     * @return a copy of the secret key
     * @throws IllegalStateException after {@link #destroy()}
     */
    public byte[] secretKey() {
        synchronized (secretKey) {
            if (destroyed) {
                throw new IllegalStateException("the secret key of this key pair was destroyed");
            }
            return secretKey.clone();
        }
    }

    /** Overwrites the secret key held by this object. The public key stays. */
    public void destroy() {
        synchronized (secretKey) {
            Arrays.fill(secretKey, (byte) 0);
            destroyed = true;
        }
    }

    /**
     * Whether {@link #destroy()} was called.
     *
     * @return {@code true} once the secret key was overwritten
     */
    public boolean isDestroyed() {
        return destroyed;
    }

    /**
     * Never shows the secret key: this text ends up in logs and stack traces.
     *
     * @return the size of the public key and nothing about the secret key
     */
    @Override
    public String toString() {
        return "KeyPair(publicKey=<" + publicKey.length + " bytes>, secretKey=<redacted>)";
    }
}
