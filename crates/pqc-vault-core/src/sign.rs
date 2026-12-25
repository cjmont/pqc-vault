//! Digital signatures.
//!
//! Two kinds of signing key exist, told apart by the key-type byte of the
//! `PQCK` blob. `sign` and `verify` pick the scheme from the key they are given.
//!
//! **Hybrid: Ed25519 + ML-DSA-65** (suite 2, the default). A signature is valid
//! only if both component signatures are, so a forger has to break the
//! classical *and* the post-quantum scheme. Neither component signs the message
//! directly. Both sign
//!
//! ```text
//! M' = "pqc-vault/v2/hybrid-sign" | len(context) (1 byte) | context
//!      | SHA-256(public key blob) | SHA-512(message)
//! ```
//!
//! so a signature is bound to the application context it was made for and to
//! the exact hybrid public key, and neither half verifies outside this scheme
//! (ML-DSA is additionally called with the context string `pqc-vault/v2/sign`).
//! The secret key is the two 32-byte seeds; both private keys are re-derived
//! from them, so a secret blob is 70 bytes and the public key can always be
//! recomputed from it.
//!
//! ```text
//! public key   "PQCK" | 1 | 0x05 | Ed25519 public key (32) | ML-DSA-65 public key (1952)
//! secret key   "PQCK" | 1 | 0x06 | Ed25519 seed (32)       | ML-DSA-65 seed (32)
//! signature    "PQCS" | 1 | 0x02 | Ed25519 signature (64)  | ML-DSA-65 signature (3309)
//! ```
//!
//! **ML-DSA-65 only** (suite 1, the keys and signatures of 0.1.x). Still signed
//! and verified, unchanged, with the fixed context `pqc-vault/v1/sign`. These
//! keys cannot carry an application context.
//!
//! ```text
//! public key   "PQCK" | 1 | 0x03 | ML-DSA-65 public key (1952)
//! secret key   "PQCK" | 1 | 0x04 | ML-DSA-65 expanded signing key (4032)
//! signature    "PQCS" | 1 | 0x01 | ML-DSA-65 signature (3309)
//! ```

use ed25519_dalek::{
    Signature as EdSignature, Signer, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey,
};
use libcrux_ml_dsa::ml_dsa_65::{
    self, MLDSA65Signature, MLDSA65SigningKey, MLDSA65VerificationKey,
};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::keys::{self, HDR, KT_HSIGN_PUBLIC, KT_HSIGN_SECRET, KT_SIGN_PUBLIC, KT_SIGN_SECRET};
use crate::rng;

/// ML-DSA-65 verification (public) key length.
pub const SIGN_PK: usize = MLDSA65VerificationKey::len();
/// ML-DSA-65 signing (secret) key length.
pub const SIGN_SK: usize = MLDSA65SigningKey::len();
/// ML-DSA-65 raw signature length.
pub const SIGN_RAW: usize = MLDSA65Signature::len();
/// ML-DSA-65 key-generation seed length.
const MLDSA_SEED: usize = libcrux_ml_dsa::KEY_GENERATION_RANDOMNESS_SIZE;

const ED_PK: usize = 32;
const ED_SEED: usize = 32;
const ED_SIG: usize = 64;

/// Serialized ML-DSA-only public-key blob length.
pub const SIGN_PUBLIC_BLOB: usize = HDR + SIGN_PK;
/// Serialized ML-DSA-only secret-key blob length.
pub const SIGN_SECRET_BLOB: usize = HDR + SIGN_SK;
/// Serialized hybrid public-key blob length.
pub const HSIGN_PUBLIC_BLOB: usize = HDR + ED_PK + SIGN_PK;
/// Serialized hybrid secret-key blob length.
pub const HSIGN_SECRET_BLOB: usize = HDR + ED_SEED + MLDSA_SEED;

// Signature wire header.
const SIG_MAGIC: [u8; 4] = *b"PQCS";
const SIG_VERSION: u8 = 1;
const SIG_SUITE_MLDSA65: u8 = 1;
const SIG_SUITE_HYBRID: u8 = 2;
const SIG_HDR: usize = 4 + 1 + 1;
/// Total length of a serialized ML-DSA-only signature blob.
pub const SIGNATURE_BLOB: usize = SIG_HDR + SIGN_RAW;
/// Total length of a serialized hybrid signature blob.
pub const HSIGNATURE_BLOB: usize = SIG_HDR + ED_SIG + SIGN_RAW;

/// ML-DSA context string of suite 1 (ML-DSA-65 only).
const SIGN_CONTEXT: &[u8] = b"pqc-vault/v1/sign";
/// ML-DSA context string of suite 2 (the ML-DSA half of a hybrid signature).
const HSIGN_CONTEXT: &[u8] = b"pqc-vault/v2/sign";
/// Prefix of the message both halves of a hybrid signature sign.
const HSIGN_DOMAIN: &[u8] = b"pqc-vault/v2/hybrid-sign";
/// Longest application context.
const MAX_CONTEXT: usize = 255;

/// An ML-DSA signing key that wipes itself on drop (the libcrux type does not).
///
/// The key lives on the heap: moving the guard moves a pointer, never the 4032
/// key bytes, so returning it from a function leaves no copy on the stack.
struct SigningKey(Box<MLDSA65SigningKey>);

impl SigningKey {
    fn zeroed() -> Self {
        SigningKey(Box::new(MLDSA65SigningKey::zero()))
    }

    /// Copy key material straight into the guarded buffer.
    fn from_slice(material: &[u8]) -> Result<Self> {
        if material.len() != SIGN_SK {
            return Err(Error::InvalidKey);
        }
        let mut key = Self::zeroed();
        key.0.as_mut_slice().copy_from_slice(material);
        Ok(key)
    }

    /// Derive the key pair of `seed`, writing the signing key straight into
    /// the guarded buffer. Returns it with the public key.
    ///
    /// This calls libcrux's portable implementation, the entry point that
    /// writes into a caller-provided buffer: the default one returns the key
    /// by value and leaves a copy of it on the stack. Key generation is
    /// deterministic, so both give the same key pair.
    fn derive(seed: &[u8; MLDSA_SEED]) -> (Self, [u8; SIGN_PK]) {
        let mut key = Self::zeroed();
        let mut public = [0u8; SIGN_PK];
        ml_dsa_65::portable::generate_key_pair_mut(*seed, key.0.as_ref_mut(), &mut public);
        (key, public)
    }
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

fn signature_header(out: &mut Vec<u8>, suite: u8) {
    out.extend_from_slice(&SIG_MAGIC);
    out.push(SIG_VERSION);
    out.push(suite);
}

/// True if `blob` is a signature blob of `suite` with the right total length.
fn is_signature(blob: &[u8], suite: u8, total: usize) -> bool {
    blob.len() == total && blob[0..4] == SIG_MAGIC && blob[4] == SIG_VERSION && blob[5] == suite
}

// ---------------------------------------------------------------- hybrid

/// A hybrid secret key expanded from its two seeds. Everything secret in here
/// wipes itself on drop. (Moving the Ed25519 key can still leave a copy of its
/// 32-byte seed on the stack; Rust offers no way to prevent that.)
struct HybridSecret {
    ed25519: EdSigningKey,
    mldsa: SigningKey,
    /// The public-key blob that belongs to this secret key.
    public_blob: Vec<u8>,
}

fn expand_hybrid(secret_blob: &[u8]) -> Result<HybridSecret> {
    keys::check_header(secret_blob, KT_HSIGN_SECRET, HSIGN_SECRET_BLOB)?;

    let mut ed_seed = Zeroizing::new([0u8; ED_SEED]);
    ed_seed.copy_from_slice(&secret_blob[HDR..HDR + ED_SEED]);
    let mut mldsa_seed = Zeroizing::new([0u8; MLDSA_SEED]);
    mldsa_seed.copy_from_slice(&secret_blob[HDR + ED_SEED..]);

    let ed25519 = EdSigningKey::from_bytes(&ed_seed);
    let (mldsa, mldsa_public) = SigningKey::derive(&mldsa_seed);

    let mut public_blob = Vec::with_capacity(HSIGN_PUBLIC_BLOB);
    keys::write_header(&mut public_blob, KT_HSIGN_PUBLIC);
    public_blob.extend_from_slice(ed25519.verifying_key().as_bytes());
    public_blob.extend_from_slice(&mldsa_public);

    Ok(HybridSecret {
        ed25519,
        mldsa,
        public_blob,
    })
}

/// The message both halves of a hybrid signature sign (see the module docs).
/// Every field has a fixed length or is length-prefixed, so the encoding is
/// injective.
fn hybrid_message(public_blob: &[u8], context: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    if context.len() > MAX_CONTEXT {
        return Err(Error::ContextTooLong);
    }
    let mut out = Vec::with_capacity(HSIGN_DOMAIN.len() + 1 + context.len() + 32 + 64);
    out.extend_from_slice(HSIGN_DOMAIN);
    out.push(context.len() as u8);
    out.extend_from_slice(context);
    out.extend_from_slice(&Sha256::digest(public_blob));
    out.extend_from_slice(&Sha512::digest(message));
    Ok(out)
}

fn sign_hybrid(message: &[u8], secret_blob: &[u8], context: &[u8]) -> Result<Vec<u8>> {
    let secret = expand_hybrid(secret_blob)?;
    let to_sign = hybrid_message(&secret.public_blob, context, message)?;

    let ed_signature = secret.ed25519.sign(&to_sign);

    // Hedged signing: fresh randomness per signature, wiped afterwards.
    let randomness = rng::secret_array::<{ libcrux_ml_dsa::SIGNING_RANDOMNESS_SIZE }>()?;
    let mldsa_signature = ml_dsa_65::sign(&secret.mldsa.0, &to_sign, HSIGN_CONTEXT, *randomness)
        .map_err(|_| Error::Internal)?;

    let mut out = Vec::with_capacity(HSIGNATURE_BLOB);
    signature_header(&mut out, SIG_SUITE_HYBRID);
    out.extend_from_slice(&ed_signature.to_bytes());
    out.extend_from_slice(mldsa_signature.as_ref());
    Ok(out)
}

fn verify_hybrid(
    message: &[u8],
    signature_blob: &[u8],
    public_blob: &[u8],
    context: &[u8],
) -> Result<bool> {
    keys::check_header(public_blob, KT_HSIGN_PUBLIC, HSIGN_PUBLIC_BLOB)?;

    // A public key that is not a valid Ed25519 point, or is a low-order point
    // (under which forged signatures can verify), is a key error.
    let mut ed_pk = [0u8; ED_PK];
    ed_pk.copy_from_slice(&public_blob[HDR..HDR + ED_PK]);
    let ed_key = EdVerifyingKey::from_bytes(&ed_pk).map_err(|_| Error::InvalidKey)?;
    if ed_key.is_weak() {
        return Err(Error::InvalidKey);
    }
    let mut mldsa_pk = [0u8; SIGN_PK];
    mldsa_pk.copy_from_slice(&public_blob[HDR + ED_PK..]);
    let mldsa_key = MLDSA65VerificationKey::new(mldsa_pk);

    let to_verify = hybrid_message(public_blob, context, message)?;

    // Untrusted signature: any structural problem means "not valid".
    if !is_signature(signature_blob, SIG_SUITE_HYBRID, HSIGNATURE_BLOB) {
        return Ok(false);
    }
    let mut ed_sig = [0u8; ED_SIG];
    ed_sig.copy_from_slice(&signature_blob[SIG_HDR..SIG_HDR + ED_SIG]);
    let mut mldsa_sig = [0u8; SIGN_RAW];
    mldsa_sig.copy_from_slice(&signature_blob[SIG_HDR + ED_SIG..]);

    // Both halves are always checked; the result is their conjunction.
    // `verify_strict` rejects non-canonical and small-order encodings.
    let ed_ok = ed_key
        .verify_strict(&to_verify, &EdSignature::from_bytes(&ed_sig))
        .is_ok();
    let mldsa_ok = ml_dsa_65::verify(
        &mldsa_key,
        &to_verify,
        HSIGN_CONTEXT,
        &MLDSA65Signature::new(mldsa_sig),
    )
    .is_ok();
    Ok(ed_ok & mldsa_ok)
}

// ---------------------------------------------------------- ML-DSA only

fn sign_mldsa(message: &[u8], secret_blob: &[u8]) -> Result<Vec<u8>> {
    keys::check_header(secret_blob, KT_SIGN_SECRET, SIGN_SECRET_BLOB)?;
    let signing_key = SigningKey::from_slice(&secret_blob[HDR..])?;

    // Hedged signing: fresh randomness per signature, wiped afterwards.
    let randomness = rng::secret_array::<{ libcrux_ml_dsa::SIGNING_RANDOMNESS_SIZE }>()?;
    let signature = ml_dsa_65::sign(&signing_key.0, message, SIGN_CONTEXT, *randomness)
        .map_err(|_| Error::Internal)?;

    let mut out = Vec::with_capacity(SIGNATURE_BLOB);
    signature_header(&mut out, SIG_SUITE_MLDSA65);
    out.extend_from_slice(signature.as_ref());
    Ok(out)
}

fn verify_mldsa(message: &[u8], signature_blob: &[u8], public_blob: &[u8]) -> Result<bool> {
    keys::check_header(public_blob, KT_SIGN_PUBLIC, SIGN_PUBLIC_BLOB)?;
    let mut pk_bytes = [0u8; SIGN_PK];
    pk_bytes.copy_from_slice(&public_blob[HDR..]);
    let verification_key = MLDSA65VerificationKey::new(pk_bytes);

    // Untrusted signature: any structural problem means "not valid".
    if !is_signature(signature_blob, SIG_SUITE_MLDSA65, SIGNATURE_BLOB) {
        return Ok(false);
    }
    let mut sig_bytes = [0u8; SIGN_RAW];
    sig_bytes.copy_from_slice(&signature_blob[SIG_HDR..]);
    let signature = MLDSA65Signature::new(sig_bytes);

    Ok(ml_dsa_65::verify(&verification_key, message, SIGN_CONTEXT, &signature).is_ok())
}

// ------------------------------------------------------------ public API

/// Generate a hybrid Ed25519 + ML-DSA-65 signing keypair. Returns
/// `(public_blob, secret_blob)`.
///
/// Use this for the wallet identity keypair that authorizes transfers and login
/// challenges. Publish the public blob and guard the secret blob.
///
/// Releases before 0.2.0 cannot verify signatures made with these keys; for
/// such verifiers use [`generate_signing_keypair_ml_dsa`].
///
/// # Example
///
/// ```
/// use pqc_vault::{generate_signing_keypair, sign, verify};
///
/// let (public, secret) = generate_signing_keypair()?;
/// let signature = sign(b"login challenge 4f2a", &secret)?;
/// assert!(verify(b"login challenge 4f2a", &signature, &public)?);
/// # Ok::<(), pqc_vault::Error>(())
/// ```
pub fn generate_signing_keypair() -> Result<(Vec<u8>, Vec<u8>)> {
    let ed_seed = rng::secret_array::<ED_SEED>()?;
    let mldsa_seed = rng::secret_array::<MLDSA_SEED>()?;

    let mut secret = Vec::with_capacity(HSIGN_SECRET_BLOB);
    keys::write_header(&mut secret, KT_HSIGN_SECRET);
    secret.extend_from_slice(ed_seed.as_ref());
    secret.extend_from_slice(mldsa_seed.as_ref());

    let public = expand_hybrid(&secret)?.public_blob;
    Ok((public, secret))
}

/// Generate an ML-DSA-65-only signing keypair, the kind 0.1.x produced.
///
/// Only for verifiers that are still older than 0.2.0. These signatures have no
/// classical component and cannot be bound to an application context; prefer
/// [`generate_signing_keypair`].
///
/// # Example
///
/// ```
/// use pqc_vault::{generate_signing_keypair_ml_dsa, sign, verify};
///
/// let (public, secret) = generate_signing_keypair_ml_dsa()?;
/// let signature = sign(b"verifiable by 0.1.x", &secret)?;
/// assert!(verify(b"verifiable by 0.1.x", &signature, &public)?);
/// # Ok::<(), pqc_vault::Error>(())
/// ```
pub fn generate_signing_keypair_ml_dsa() -> Result<(Vec<u8>, Vec<u8>)> {
    // The seed is the whole signing key in compressed form: wipe it like one.
    let seed = rng::secret_array::<MLDSA_SEED>()?;
    let (signing_key, verification_key) = SigningKey::derive(&seed);

    let mut public = Vec::with_capacity(SIGN_PUBLIC_BLOB);
    keys::write_header(&mut public, KT_SIGN_PUBLIC);
    public.extend_from_slice(&verification_key);

    let mut secret = Vec::with_capacity(SIGN_SECRET_BLOB);
    keys::write_header(&mut secret, KT_SIGN_SECRET);
    secret.extend_from_slice(signing_key.0.as_slice());

    Ok((public, secret))
}

/// Sign `message` with a signing secret-key blob. Returns a signature blob.
///
/// The scheme follows the key: a hybrid key gives a hybrid signature, an
/// ML-DSA-only key gives the 0.1.x signature. Equivalent to
/// [`sign_with_context`] with an empty context.
///
/// # Example
///
/// ```
/// use pqc_vault::{generate_signing_keypair, sign, verify};
///
/// let (public, secret) = generate_signing_keypair()?;
/// let order = br#"{"to":"wallet_5","amount_eur":75}"#;
/// let signature = sign(order, &secret)?;
/// assert!(verify(order, &signature, &public)?);
/// # Ok::<(), pqc_vault::Error>(())
/// ```
pub fn sign(message: &[u8], secret_blob: &[u8]) -> Result<Vec<u8>> {
    sign_with_context(message, secret_blob, &[])
}

/// Sign `message` for one purpose, named by `context` (at most 255 bytes).
///
/// The signature only verifies under the same context, so a signature made to
/// answer a login challenge can never be replayed as a transfer order, even if
/// the signed bytes happen to match.
///
/// Returns [`Error::ContextTooLong`] for a context above 255 bytes, and
/// [`Error::Unsupported`] for a non-empty context with an ML-DSA-only key.
///
/// # Example
///
/// ```
/// use pqc_vault::{generate_signing_keypair, sign_with_context, verify_with_context};
///
/// let (public, secret) = generate_signing_keypair()?;
/// let challenge = b"4f2a9c";
/// let signature = sign_with_context(challenge, &secret, b"login")?;
///
/// assert!(verify_with_context(challenge, &signature, &public, b"login")?);
/// assert!(!verify_with_context(challenge, &signature, &public, b"transfer")?);
/// # Ok::<(), pqc_vault::Error>(())
/// ```
pub fn sign_with_context(message: &[u8], secret_blob: &[u8], context: &[u8]) -> Result<Vec<u8>> {
    match keys::key_type(secret_blob)? {
        KT_HSIGN_SECRET => sign_hybrid(message, secret_blob, context),
        KT_SIGN_SECRET if context.is_empty() => sign_mldsa(message, secret_blob),
        KT_SIGN_SECRET => {
            // Report a malformed key as such before the unsupported option.
            keys::check_header(secret_blob, KT_SIGN_SECRET, SIGN_SECRET_BLOB)?;
            Err(Error::Unsupported)
        }
        _ => Err(Error::InvalidKey),
    }
}

/// Verify `signature_blob` over `message` against a signing public-key blob.
///
/// Returns `Ok(true)` when the signature is valid for this exact message and
/// `Ok(false)` when it is not: check the boolean. [`ensure_valid`] returns an
/// error instead, for callers that rely on `?`. A malformed signature blob is treated as
/// untrusted input and also yields `Ok(false)`. A malformed public-key blob is a
/// caller error and returns `Err(InvalidKey)`. Equivalent to
/// [`verify_with_context`] with an empty context.
///
/// # Example
///
/// ```
/// use pqc_vault::{generate_signing_keypair, sign, verify};
///
/// let (public, secret) = generate_signing_keypair()?;
/// let transfer = br#"{"to":"wallet_88","amount_eur":250}"#;
/// let signature = sign(transfer, &secret)?;
///
/// assert!(verify(transfer, &signature, &public)?);
///
/// // The amount was raised after signing. Verification fails.
/// let altered = br#"{"to":"wallet_88","amount_eur":9000}"#;
/// assert!(!verify(altered, &signature, &public)?);
/// # Ok::<(), pqc_vault::Error>(())
/// ```
pub fn verify(message: &[u8], signature_blob: &[u8], public_blob: &[u8]) -> Result<bool> {
    verify_with_context(message, signature_blob, public_blob, &[])
}

/// Verify a signature made with [`sign_with_context`] for the same `context`.
///
/// A signature made under another context is not valid here (`Ok(false)`). An
/// ML-DSA-only key carries no context, so a non-empty one never verifies.
///
/// # Example
///
/// ```
/// use pqc_vault::{generate_signing_keypair, sign_with_context, verify_with_context};
///
/// let (public, secret) = generate_signing_keypair()?;
/// let order = br#"{"to":"wallet_88","amount_eur":250}"#;
/// let signature = sign_with_context(order, &secret, b"transfer/v1")?;
/// assert!(verify_with_context(order, &signature, &public, b"transfer/v1")?);
/// # Ok::<(), pqc_vault::Error>(())
/// ```
pub fn verify_with_context(
    message: &[u8],
    signature_blob: &[u8],
    public_blob: &[u8],
    context: &[u8],
) -> Result<bool> {
    match keys::key_type(public_blob)? {
        KT_HSIGN_PUBLIC => verify_hybrid(message, signature_blob, public_blob, context),
        KT_SIGN_PUBLIC => {
            let valid = verify_mldsa(message, signature_blob, public_blob)?;
            Ok(valid && context.is_empty())
        }
        _ => Err(Error::InvalidKey),
    }
}

/// Verify a signature and turn "not valid" into an error.
///
/// `Ok(())` when the signature is valid, `Err(Error::VerificationFailed)` when
/// it is not. Use it where a failed verification should stop the caller through
/// `?`: with [`verify`], `verify(..)?;` compiles and silently discards the
/// `false` of a forged signature.
///
/// # Example
///
/// ```
/// use pqc_vault::{ensure_valid, generate_signing_keypair, sign, Error};
///
/// let (public, secret) = generate_signing_keypair()?;
/// let order = br#"{"to":"wallet_88","amount_eur":250}"#;
/// let signature = sign(order, &secret)?;
///
/// ensure_valid(order, &signature, &public)?; // continues only if valid
///
/// let altered = br#"{"to":"wallet_88","amount_eur":9000}"#;
/// assert_eq!(ensure_valid(altered, &signature, &public), Err(Error::VerificationFailed));
/// # Ok::<(), pqc_vault::Error>(())
/// ```
pub fn ensure_valid(message: &[u8], signature_blob: &[u8], public_blob: &[u8]) -> Result<()> {
    ensure_valid_with_context(message, signature_blob, public_blob, &[])
}

/// Like [`ensure_valid`], for a signature made with [`sign_with_context`].
///
/// # Example
///
/// ```
/// use pqc_vault::{ensure_valid_with_context, generate_signing_keypair, sign_with_context, Error};
///
/// let (public, secret) = generate_signing_keypair()?;
/// let challenge = b"login challenge 4f2a";
/// let signature = sign_with_context(challenge, &secret, b"login")?;
///
/// ensure_valid_with_context(challenge, &signature, &public, b"login")?;
/// assert_eq!(
///     ensure_valid_with_context(challenge, &signature, &public, b"transfer"),
///     Err(Error::VerificationFailed)
/// );
/// # Ok::<(), pqc_vault::Error>(())
/// ```
pub fn ensure_valid_with_context(
    message: &[u8],
    signature_blob: &[u8],
    public_blob: &[u8],
    context: &[u8],
) -> Result<()> {
    if verify_with_context(message, signature_blob, public_blob, context)? {
        Ok(())
    } else {
        Err(Error::VerificationFailed)
    }
}

/// Derive the public-key blob from a hybrid signing secret-key blob.
pub(crate) fn hybrid_public_from_secret(secret_blob: &[u8]) -> Result<Vec<u8>> {
    Ok(expand_hybrid(secret_blob)?.public_blob)
}
