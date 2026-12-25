//! Hybrid public-key encryption: `seal` / `open`.
//!
//! Scheme (suite 1):
//!   1. Ephemeral X25519 DH against the recipient's static X25519 key.
//!   2. ML-KEM-768 encapsulation against the recipient's static ML-KEM key.
//!   3. `key = HKDF-SHA256(ikm = mlkem_ss || x25519_ss, salt, info)`, where
//!      `info` binds the protocol label, suite, ML-KEM ciphertext and ephemeral
//!      X25519 public key (transcript binding).
//!   4. `AES-256-GCM` over the payload, with the full wire header as AAD.
//!
//! Both shared secrets must be combined for an attacker to recover the key:
//! breaking only X25519 (classical) or only ML-KEM (quantum) is insufficient.
//!
//! Input checks:
//!   * `seal` refuses a recipient key whose ML-KEM part fails the FIPS 203
//!     encapsulation-key check, or whose X25519 part is a low-order point (the
//!     Diffie-Hellman result would be all-zero and the classical half of the
//!     hybrid would contribute nothing).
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
use sha2::Sha256;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::format::{self, NONCE_LEN};
use crate::keys::{self, SHARED_SECRET, X25519_SK};
use crate::rng;

/// HKDF salt: fixed protocol label (domain separation across versions).
const HKDF_SALT: &[u8] = b"pqc-vault/v1/salt";
/// HKDF info prefix.
const HKDF_INFO: &[u8] = b"pqc-vault/v1/seal";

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
/// transcript (suite, ML-KEM ciphertext, ephemeral X25519 key) into `info`.
fn derive_key(
    mlkem_ss: &[u8; SHARED_SECRET],
    x25519_ss: &[u8; SHARED_SECRET],
    mlkem_ct: &[u8],
    eph_pk: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new([0u8; SHARED_SECRET * 2]);
    ikm[..SHARED_SECRET].copy_from_slice(mlkem_ss);
    ikm[SHARED_SECRET..].copy_from_slice(x25519_ss);

    let mut info = Vec::with_capacity(HKDF_INFO.len() + 1 + mlkem_ct.len() + eph_pk.len());
    info.extend_from_slice(HKDF_INFO);
    info.push(format::SUITE_HYBRID_V1);
    info.extend_from_slice(mlkem_ct);
    info.extend_from_slice(eph_pk);

    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), ikm.as_ref());
    let mut key = Zeroizing::new([0u8; 32]);
    // expand only fails on absurd output lengths; 32 is always valid.
    hk.expand(&info, key.as_mut())
        .map_err(|_| Error::Internal)?;
    Ok(key)
}

/// Encrypt `data` to a recipient identified by their KEM public-key blob.
///
/// Returns [`Error::InvalidKey`] if the blob is not a KEM public key, if its
/// ML-KEM part fails the FIPS 203 encapsulation-key check, or if its X25519
/// part is a low-order point.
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

    // 3. Derive AES key.
    let eph_pk_bytes = *eph_public.as_bytes();
    let key = derive_key(
        &mlkem_ss,
        x25519_ss.as_bytes(),
        kem_ct.as_ref(),
        &eph_pk_bytes,
    )?;

    // 4. AES-256-GCM, header as AAD.
    let nonce_bytes = rng::array::<NONCE_LEN>()?;
    let header = format::header(kem_ct.as_ref(), &eph_pk_bytes, &nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| Error::Internal)?;
    let body_and_tag = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: data,
                aad: &header,
            },
        )
        .map_err(|_| Error::Internal)?;

    let mut out = header;
    out.extend_from_slice(&body_and_tag);
    Ok(out)
}

/// Decrypt a sealed message using the recipient's KEM secret-key blob.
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
    let parsed = format::parse(sealed)?;
    let recipient = keys::decode_secret(recipient_secret)?;

    // FIPS 203 section 7.3 decapsulation-key check (hash of the embedded
    // encapsulation key). It depends on the key alone, never on the message,
    // so reporting it as a key error tells an attacker nothing.
    let kem_ct = MlKem768Ciphertext::from(parsed.mlkem_ct);
    if !mlkem768::validate_private_key(&recipient.mlkem, &kem_ct) {
        return Err(Error::InvalidKey);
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
    let mut mlkem_ss_raw = mlkem768::decapsulate(&recipient.mlkem, &kem_ct);
    let mlkem_ss = take(&mut mlkem_ss_raw);

    let key = derive_key(
        &mlkem_ss,
        x25519_ss.as_bytes(),
        parsed.mlkem_ct,
        parsed.eph_pk,
    )?;

    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| Error::Internal)?;
    cipher
        .decrypt(
            &Nonce::from(*parsed.nonce),
            Payload {
                msg: parsed.body_and_tag,
                aad: parsed.header,
            },
        )
        .map_err(|_| Error::DecryptionFailed)
}
