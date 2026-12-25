/**
 * pqc-vault: hybrid post-quantum encryption and signatures for Java.
 *
 * <p>Encryption combines X25519 with ML-KEM-768; signatures combine Ed25519
 * with ML-DSA-65. In both cases an attacker has to break the classical and the
 * post-quantum scheme. The post-quantum primitives come from the formally
 * verified libcrux backend.
 *
 * <p>Everything is a static method of {@link io.github.cjmont.pqcvault.PqcVault}.
 * Keys, sealed messages and signatures are {@code byte[]}, in the same format
 * the Node.js package, the Python package and the Rust crate write: what one
 * seals, the others open.
 *
 * <pre>{@code
 * KeyPair keys = PqcVault.generateKeypair();
 * byte[] sealed = PqcVault.seal(record, keys.publicKey(), aad);
 * byte[] opened = PqcVault.open(sealed, keys.secretKey(), aad);
 * }</pre>
 *
 * <p>The methods are thread safe and blocking. A {@code null} argument is a
 * {@link java.lang.NullPointerException}; every other failure is a
 * {@link io.github.cjmont.pqcvault.PqcVaultException} with a stable
 * {@linkplain io.github.cjmont.pqcvault.PqcVaultException#code() code}.
 *
 * <p>The cryptography runs in a native library that ships inside the JAR for
 * Linux (glibc and musl), macOS and Windows, on x64 and arm64. It is unpacked
 * to the temporary directory and loaded on first use. Two system properties
 * change that: {@code pqcvault.tmpdir} names another directory to unpack to
 * (for a temporary directory mounted {@code noexec}), and
 * {@code pqcvault.library.path} names a library file to load instead.
 */
package io.github.cjmont.pqcvault;
