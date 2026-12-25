//! Opaque error type.
//!
//! Errors never carry secret material and never distinguish *why* a decryption
//! failed (bad tag vs. bad KEM vs. wrong key) — every post-parse failure during
//! `open` collapses to a single `DecryptionFailed` to avoid giving an attacker
//! a decryption / padding oracle. Structural parse errors (wrong magic, wrong
//! length) are reported separately because they reveal nothing secret.

use core::fmt;

/// Result alias for pqc-vault-core operations.
pub type Result<T> = core::result::Result<T, Error>;

/// The single error type exposed by this crate. `Display` output is generic.
///
/// The enum is `non_exhaustive`: match with a wildcard arm, new variants can be
/// added in a minor release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A key blob was rejected: bad magic, version, type or length, or key
    /// material that fails validation (an ML-KEM key that fails the FIPS 203
    /// input checks, or a low-order X25519 public key).
    InvalidKey,
    /// A sealed message was structurally malformed (bad magic/version/length).
    InvalidCiphertext,
    /// Decryption failed. Intentionally uniform: covers AEAD tag failure,
    /// wrong recipient key, and any other cryptographic failure during `open`.
    DecryptionFailed,
    /// A signature did not verify. Returned by `ensure_valid` and
    /// `ensure_valid_with_context`; `verify` reports the same as `Ok(false)`.
    VerificationFailed,
    /// The system RNG could not be read.
    RandomnessUnavailable,
    /// The message is larger than a single sealed message can carry (the
    /// AES-GCM limit of 2^36 - 32 bytes).
    MessageTooLarge,
    /// A signing context longer than 255 bytes.
    ContextTooLong,
    /// The operation is not available for this key type: a signing context
    /// with an ML-DSA-only (0.1.x) key, or deriving the public key from one.
    Unsupported,
    /// An unexpected internal failure (should not occur with valid inputs).
    Internal,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Error::InvalidKey => "invalid key",
            Error::InvalidCiphertext => "invalid ciphertext format",
            Error::DecryptionFailed => "decryption failed",
            Error::VerificationFailed => "verification failed",
            Error::RandomnessUnavailable => "system randomness unavailable",
            Error::MessageTooLarge => "message too large",
            Error::ContextTooLong => "context too long",
            Error::Unsupported => "operation not supported for this key type",
            Error::Internal => "internal error",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for Error {}
