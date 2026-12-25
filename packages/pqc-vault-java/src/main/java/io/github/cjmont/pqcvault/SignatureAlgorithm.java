package io.github.cjmont.pqcvault;

/** The scheme of a signing key pair. A signature follows the key that made it. */
public enum SignatureAlgorithm {
    /**
     * Ed25519 and ML-DSA-65 together, the default. A signature is valid only if
     * both halves are.
     */
    HYBRID,

    /**
     * ML-DSA-65 alone, the keys pqc-vault 0.1.x produced. Use it only for
     * verifiers older than 0.2.0. It cannot sign under a context, and its
     * public key cannot be recomputed from the secret key.
     */
    ML_DSA_65
}
