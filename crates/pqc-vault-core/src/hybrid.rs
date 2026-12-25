//! Hybrid public-key encryption: `seal` / `open`.
//!
//! Both suites use the same primitives:
//!   1. Ephemeral X25519 DH against the recipient's static X25519 key.
//!   2. ML-KEM-768 encapsulation against the recipient's static ML-KEM key.
//!   3. `key = HKDF-SHA256(ikm = mlkem_ss || x25519_ss, salt, info)`.
//!   4. `AES-256-GCM` over the payload.
//!
//! Suite 1 (written by 0.1.x, still opened):
//!   * `info = "pqc-vault/v1/seal" || suite || mlkem_ct || eph_pk`
//!   * AEAD associated data = the wire header.
//!
//! Suite 2 (written by default):
//!   * `info = "pqc-vault/v2/seal" || suite || mlkem_ct || eph_pk || SHA-256(recipient public key blob)`
//!   * AEAD associated data = the wire header followed by the caller's
//!     associated data.
//!
//! Binding the recipient public key means a message only opens under the exact
//! key it was sealed to: Diffie-Hellman alone does not commit to the public key
//! it was computed against. The associated data ties a message to its context
//! (a record id, a tenant, a purpose), so a sealed blob cannot be moved to
//! another place and still open.
//!
//! Both shared secrets must be combined for an attacker to recover the key:
//! breaking only X25519 (classical) or only ML-KEM (quantum) is insufficient.
//! The ML-KEM secret comes first in the HKDF input.
//!
//! Input checks:
//!   * `seal` refuses a recipient key whose ML-KEM part fails the FIPS 203
//!     encapsulation-key check, whose X25519 part is not canonically encoded,
//!     or whose X25519 part is a low-order point (the Diffie-Hellman result
//!     would be all-zero and the classical half would contribute nothing).
//!   * `open` refuses a secret key that fails the FIPS 203 decapsulation-key
//!     check, and a message whose ephemeral X25519 key is a low-order point.
//!
//! Every secret intermediate (ephemeral scalar, encapsulation randomness, both
//! shared secrets, the HKDF input and the AES key) is wiped when it goes out of
//! scope, on the error paths as well as on success.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::format::{self, NONCE_LEN, SUITE_HYBRID_V1, SUITE_HYBRID_V2};
use crate::keys::{self, SHARED_SECRET, X25519_SK};
use crate::rng;

/// HKDF salt and info prefix of a suite (domain separation between suites).
fn labels(suite: u8) -> (&'static [u8], &'static [u8]) {
    match suite {
        SUITE_HYBRID_V1 => (b"pqc-vault/v1/salt", b"pqc-vault/v1/seal"),
        _ => (b"pqc-vault/v2/salt", b"pqc-vault/v2/seal"),
    }
}

/// Largest plaintext one AES-GCM invocation may encrypt (NIST SP 800-38D):
/// 2^39 - 256 bits.
const MAX_PLAINTEXT_LEN: u64 = (1 << 36) - 32;

/// Move a secret array into a wipe-on-drop wrapper and wipe the original.
fn take<const N: usize>(raw: &mut [u8; N]) -> Zeroizing<[u8; N]> {
    let owned = Zeroizing::new(*raw);
    raw.zeroize();
    owned
}

/// Derive the 32-byte AES-256 key from the two shared secrets, binding the
/// transcript into `info`: suite, ML-KEM ciphertext, ephemeral X25519 key and,
/// for suite 2, the hash of the recipient public key (`binding`; empty for
/// suite 1).
fn derive_key(
    suite: u8,
    mlkem_ss: &[u8; SHARED_SECRET],
    x25519_ss: &[u8; SHARED_SECRET],
    mlkem_ct: &[u8],
    eph_pk: &[u8],
    binding: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let (salt, label) = labels(suite);

    let mut ikm = Zeroizing::new([0u8; SHARED_SECRET * 2]);
    ikm[..SHARED_SECRET].copy_from_slice(mlkem_ss);
    ikm[SHARED_SECRET..].copy_from_slice(x25519_ss);

    // Every field has a fixed length for a given suite, so the concatenation
    // is unambiguous.
    let mut info =
        Vec::with_capacity(label.len() + 1 + mlkem_ct.len() + eph_pk.len() + binding.len());
    info.extend_from_slice(label);
    info.push(suite);
    info.extend_from_slice(mlkem_ct);
    info.extend_from_slice(eph_pk);
    info.extend_from_slice(binding);

    let hk = Hkdf::<Sha256>::new(Some(salt), ikm.as_ref());
    let mut key = Zeroizing::new([0u8; 32]);
    // expand only fails on absurd output lengths; 32 is always valid.
    hk.expand(&info, key.as_mut())
        .map_err(|_| Error::Internal)?;
    Ok(key)
}

/// AEAD associated data: the header, then the caller's associated data. The
/// header has a fixed length, so the boundary between the two is unambiguous.
fn associated_data(header: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(header.len() + aad.len());
    out.extend_from_slice(header);
    out.extend_from_slice(aad);
    out
}

fn seal_suite(suite: u8, data: &[u8], recipient_public: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let recipient = keys::decode_public(recipient_public)?;
    if data.len() as u64 > MAX_PLAINTEXT_LEN {
        return Err(Error::MessageTooLarge);
    }

    // 1. Ephemeral X25519. A low-order recipient point gives an all-zero
    //    shared secret whatever the ephemeral key is: refuse it, otherwise the
    //    message would silently be protected by ML-KEM alone.
    let eph_sk_bytes = rng::secret_array::<X25519_SK>()?;
    let eph_secret = XSecret::from(*eph_sk_bytes);
    let eph_public = XPublicKey::from(&eph_secret);
    let x25519_ss = eph_secret.diffie_hellman(&XPublicKey::from(recipient.x25519));
    if !x25519_ss.was_contributory() {
        return Err(Error::InvalidKey);
    }

    // 2. ML-KEM-768 encapsulation (the key passed the FIPS 203 check on decode).
    let enc_rand = rng::secret_array::<SHARED_SECRET>()?;
    let (kem_ct, mut mlkem_ss_raw) = mlkem768::encapsulate(&recipient.mlkem, *enc_rand);
    let mlkem_ss = take(&mut mlkem_ss_raw);

    // 3. Derive the AES key. Suite 2 binds the exact public-key blob.
    let eph_pk_bytes = *eph_public.as_bytes();
    let pk_hash = Sha256::digest(recipient_public);
    let binding: &[u8] = if suite == SUITE_HYBRID_V1 {
        &[]
    } else {
        pk_hash.as_slice()
    };
    let key = derive_key(
        suite,
        &mlkem_ss,
        x25519_ss.as_bytes(),
        kem_ct.as_ref(),
        &eph_pk_bytes,
        binding,
    )?;

    // 4. AES-256-GCM over the payload.
    let nonce_bytes = rng::array::<NONCE_LEN>()?;
    let header = format::header(suite, kem_ct.as_ref(), &eph_pk_bytes, &nonce_bytes);
    let ad = associated_data(&header, aad);

    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| Error::Internal)?;
    let body_and_tag = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: data,
                aad: &ad,
            },
        )
        .map_err(|_| Error::Internal)?;

    let mut out = header;
    out.extend_from_slice(&body_and_tag);
    Ok(out)
}

/// Encrypt `data` to a recipient identified by their KEM public-key blob.
///
/// Writes a suite-2 message. Releases before 0.2.0 cannot open it: while such
/// readers are still deployed, use [`seal_v1`].
///
/// Returns [`Error::InvalidKey`] if the blob is not a KEM public key, if its
/// ML-KEM part fails the FIPS 203 encapsulation-key check, or if its X25519
/// part is not canonical or is a low-order point.
///
/// # Example
///
/// ```
/// use pqc_vault::{generate_keypair, seal, open};
///
/// let (public, secret) = generate_keypair()?;
/// let sealed = seal(b"card PIN 4821", &public)?;
/// assert_eq!(open(&sealed, &secret)?, b"card PIN 4821");
/// # Ok::<(), pqc_vault::Error>(())
/// ```
pub fn seal(data: &[u8], recipient_public: &[u8]) -> Result<Vec<u8>> {
    seal_suite(SUITE_HYBRID_V2, data, recipient_public, &[])
}

/// Encrypt `data` and bind it to `aad`, associated data that is authenticated
/// but not encrypted and not stored in the message.
///
/// The same `aad` must be given to [`open_with_aad`]. Use it to tie a sealed
/// blob to where it belongs: a record id, a tenant, a field name. A blob moved
/// to another record then fails to open.
///
/// # Example
///
/// ```
/// use pqc_vault::{generate_keypair, seal_with_aad, open_with_aad};
///
/// let (public, secret) = generate_keypair()?;
/// let sealed = seal_with_aad(b"IBAN ES91 2100 0418", &public, b"customer:8472/iban")?;
///
/// assert_eq!(
///     open_with_aad(&sealed, &secret, b"customer:8472/iban")?,
///     b"IBAN ES91 2100 0418"
/// );
/// // Copied into another customer's row, it no longer opens.
/// assert!(open_with_aad(&sealed, &secret, b"customer:9999/iban").is_err());
/// # Ok::<(), pqc_vault::Error>(())
/// ```
pub fn seal_with_aad(data: &[u8], recipient_public: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    seal_suite(SUITE_HYBRID_V2, data, recipient_public, aad)
}

/// Encrypt `data` in the suite-1 format that 0.1.x releases read.
///
/// Only for a rolling upgrade, while readers older than 0.2.0 are still
/// deployed. Suite 1 does not bind the recipient public key and cannot carry
/// associated data; prefer [`seal`] once every reader is on 0.2.0 or newer.
///
/// # Example
///
/// ```
/// use pqc_vault::{generate_keypair, seal_v1, open};
///
/// let (public, secret) = generate_keypair()?;
/// let sealed = seal_v1(b"readable by 0.1.x", &public)?;
/// assert_eq!(open(&sealed, &secret)?, b"readable by 0.1.x");
/// # Ok::<(), pqc_vault::Error>(())
/// ```
pub fn seal_v1(data: &[u8], recipient_public: &[u8]) -> Result<Vec<u8>> {
    seal_suite(SUITE_HYBRID_V1, data, recipient_public, &[])
}

/// Decrypt a sealed message using the recipient's KEM secret-key blob.
///
/// Opens both suite-1 (0.1.x) and suite-2 messages. Equivalent to
/// [`open_with_aad`] with empty associated data.
///
/// Returns [`Error::DecryptionFailed`] if the blob was tampered with or the
/// wrong secret key is used, [`Error::InvalidCiphertext`] if it is not a well
/// formed sealed blob, and [`Error::InvalidKey`] if the secret key blob is
/// malformed or fails the FIPS 203 decapsulation-key check.
///
/// # Example
///
/// ```
/// use pqc_vault::{generate_keypair, seal, open};
///
/// let (public, secret) = generate_keypair()?;
/// let sealed = seal(b"account statement 2026-Q1", &public)?;
/// let plaintext = open(&sealed, &secret)?;
/// assert_eq!(plaintext, b"account statement 2026-Q1");
/// # Ok::<(), pqc_vault::Error>(())
/// ```
pub fn open(sealed: &[u8], recipient_secret: &[u8]) -> Result<Vec<u8>> {
    open_with_aad(sealed, recipient_secret, &[])
}

/// Decrypt a message sealed with [`seal_with_aad`], checking that it was bound
/// to the same `aad`.
///
/// A different `aad`, or a non-empty `aad` with a suite-1 message (which
/// cannot carry any), fails with [`Error::DecryptionFailed`].
///
/// # Example
///
/// ```
/// use pqc_vault::{generate_keypair, seal_with_aad, open_with_aad};
///
/// let (public, secret) = generate_keypair()?;
/// let sealed = seal_with_aad(b"KYC passport scan", &public, b"case:551")?;
/// assert_eq!(open_with_aad(&sealed, &secret, b"case:551")?, b"KYC passport scan");
/// # Ok::<(), pqc_vault::Error>(())
/// ```
pub fn open_with_aad(sealed: &[u8], recipient_secret: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let parsed = format::parse(sealed)?;
    let recipient = keys::decode_secret(recipient_secret)?;

    // Suite 1 has no place for associated data: it cannot be authenticated, so
    // a caller that expects some must not get a plaintext back.
    if parsed.suite == SUITE_HYBRID_V1 && !aad.is_empty() {
        return Err(Error::DecryptionFailed);
    }

    // X25519: DH of recipient static secret with the ephemeral public key. A
    // low-order ephemeral key is never produced by `seal`; whoever sent it
    // already knows the (all-zero) result, so refusing it leaks nothing.
    let x25519_ss = recipient
        .x25519
        .diffie_hellman(&XPublicKey::from(*parsed.eph_pk));
    if !x25519_ss.was_contributory() {
        return Err(Error::DecryptionFailed);
    }

    // ML-KEM: decapsulate to recover the shared secret (implicit rejection: a
    // wrong key or a modified ciphertext yields a pseudorandom secret).
    let kem_ct = MlKem768Ciphertext::from(parsed.mlkem_ct);
    let mut mlkem_ss_raw = mlkem768::decapsulate(&recipient.mlkem, &kem_ct);
    let mlkem_ss = take(&mut mlkem_ss_raw);

    // Suite 2: the key derivation covers this recipient's own public key, so a
    // message sealed to any other key blob cannot open here.
    let pk_hash = Sha256::digest(keys::public_blob_of(&recipient));
    let binding: &[u8] = if parsed.suite == SUITE_HYBRID_V1 {
        &[]
    } else {
        pk_hash.as_slice()
    };
    let key = derive_key(
        parsed.suite,
        &mlkem_ss,
        x25519_ss.as_bytes(),
        parsed.mlkem_ct,
        parsed.eph_pk,
        binding,
    )?;

    let ad = associated_data(parsed.header, aad);
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| Error::Internal)?;
    cipher
        .decrypt(
            &Nonce::from(*parsed.nonce),
            Payload {
                msg: parsed.body_and_tag,
                aad: &ad,
            },
        )
        .map_err(|_| Error::DecryptionFailed)
}

/// Derive the public-key blob from a KEM secret-key blob.
pub(crate) fn kem_public_from_secret(secret_blob: &[u8]) -> Result<Vec<u8>> {
    let secret = keys::decode_secret(secret_blob)?;
    Ok(keys::public_blob_of(&secret))
}
