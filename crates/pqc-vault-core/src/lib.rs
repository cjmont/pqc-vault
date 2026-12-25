//! # pqc-vault
//!
//! Hybrid post-quantum cryptography for a fintech wallet. The API follows the
//! libsodium style: `seal` and `open` for encryption, `sign` and `verify` for
//! signatures, over formally verified primitives. No cryptographic primitive is
//! implemented in this crate.
//!
//! ## What a wallet uses this for
//!
//! A wallet holds two independent keypairs. A *vault* keypair protects data at
//! rest such as the recovery phrase, KYC documents and card data. An *identity*
//! keypair authorizes actions such as transfers and login challenges.
//!
//! * Encryption (`seal` and `open`) is hybrid X25519 plus ML-KEM-768, then
//!   HKDF-SHA256, then AES-256-GCM. An attacker has to break both the classical
//!   and the post-quantum part.
//! * Signatures (`sign` and `verify`) are hybrid Ed25519 plus ML-DSA-65. A
//!   signature is valid only if both halves are, so a forger has to break both.
//!
//! Encryption and signing use separate keypairs. Never reuse one for the other.
//!
//! ## Set up the wallet keys
//!
//! ```
//! use pqc_vault::{generate_keypair, generate_signing_keypair};
//!
//! // Vault keypair protects data. Identity keypair authorizes actions.
//! let (vault_public, vault_secret) = generate_keypair()?;
//! let (id_public, id_secret) = generate_signing_keypair()?;
//! assert!(!vault_public.is_empty() && !id_public.is_empty());
//! # let _ = (vault_secret, id_secret);
//! # Ok::<(), pqc_vault::Error>(())
//! ```
//!
//! ## Encrypt the recovery phrase before storing it
//!
//! The device keeps `vault_public`. The `vault_secret` stays in a secure enclave
//! or a backend vault service. Even if the backup file leaks the phrase stays
//! unreadable, and it is still safe once quantum computers arrive.
//!
//! ```
//! use pqc_vault::{generate_keypair, seal, open};
//!
//! let (vault_public, vault_secret) = generate_keypair()?;
//! let recovery_phrase = b"legal winner thank year wave sausage worth ...";
//!
//! let backup = seal(recovery_phrase, &vault_public)?; // store this blob
//! let restored = open(&backup, &vault_secret)?;       // read it back when authorized
//! assert_eq!(restored, recovery_phrase);
//! # Ok::<(), pqc_vault::Error>(())
//! ```
//!
//! ## Authorize an outgoing transfer
//!
//! The wallet signs the exact transfer instruction. The backend verifies the
//! signature with the wallet identity public key before it moves any money. If
//! one byte of the instruction changes, the signature no longer verifies.
//!
//! ```
//! use pqc_vault::{generate_signing_keypair, sign, verify};
//!
//! let (id_public, id_secret) = generate_signing_keypair()?;
//! let transfer = br#"{"to":"wallet_88","amount_eur":250,"nonce":7}"#;
//!
//! let authorization = sign(transfer, &id_secret)?;
//! assert!(verify(transfer, &authorization, &id_public)?);
//!
//! // An attacker raises the amount. Verification fails.
//! let altered = br#"{"to":"wallet_88","amount_eur":9000,"nonce":7}"#;
//! assert!(!verify(altered, &authorization, &id_public)?);
//! # Ok::<(), pqc_vault::Error>(())
//! ```
//!
//! ## Send an encrypted note to another wallet
//!
//! The counterparty shares only its public key. You seal to it and only the
//! holder of the matching secret key can open the note.
//!
//! ```
//! use pqc_vault::{generate_keypair, seal};
//!
//! // The other wallet publishes its public key.
//! let (peer_public, _peer_secret) = generate_keypair()?;
//! let note = b"invoice A-102, please pay 40 EUR";
//!
//! let packet = seal(note, &peer_public)?; // only the peer can open this
//! assert!(!packet.is_empty());
//! # Ok::<(), pqc_vault::Error>(())
//! ```
//!
//! ## Bind a sealed record to where it belongs
//!
//! Associated data is authenticated with the message but not stored in it. Use
//! it to tie a blob to its row, tenant or field. A blob copied into another
//! record then fails to open instead of decrypting to someone else's data.
//!
//! ```
//! use pqc_vault::{generate_keypair, seal_with_aad, open_with_aad};
//!
//! let (vault_public, vault_secret) = generate_keypair()?;
//! let sealed = seal_with_aad(b"4111111111111111", &vault_public, b"customer:8472/pan")?;
//!
//! assert_eq!(
//!     open_with_aad(&sealed, &vault_secret, b"customer:8472/pan")?,
//!     b"4111111111111111"
//! );
//! assert!(open_with_aad(&sealed, &vault_secret, b"customer:9999/pan").is_err());
//! # Ok::<(), pqc_vault::Error>(())
//! ```
//!
//! ## One signature, one purpose
//!
//! A context names what a signature is for. A signature made to answer a login
//! challenge does not verify as a transfer order, whatever the signed bytes.
//!
//! ```
//! use pqc_vault::{generate_signing_keypair, sign_with_context, verify_with_context};
//!
//! let (id_public, id_secret) = generate_signing_keypair()?;
//! let signature = sign_with_context(b"4f2a9c", &id_secret, b"login")?;
//!
//! assert!(verify_with_context(b"4f2a9c", &signature, &id_public, b"login")?);
//! assert!(!verify_with_context(b"4f2a9c", &signature, &id_public, b"transfer")?);
//! # Ok::<(), pqc_vault::Error>(())
//! ```
//!
//! ## Authorize and protect in a single flow
//!
//! A common wallet operation signs the public instruction and encrypts the
//! private customer data at the same time, with the two separate keypairs.
//!
//! ```
//! use pqc_vault::{generate_keypair, generate_signing_keypair, seal, open, sign, verify};
//!
//! let (vault_public, vault_secret) = generate_keypair()?;
//! let (id_public, id_secret) = generate_signing_keypair()?;
//!
//! let instruction = br#"{"op":"payout","ref":"tx_99","amount_eur":250}"#;
//! let card_data = br#"{"pan":"4111111111111111","holder":"Ada Lovelace"}"#;
//!
//! let authorization = sign(instruction, &id_secret)?; // travels in clear, signed
//! let protected = seal(card_data, &vault_public)?;    // travels encrypted
//!
//! assert!(verify(instruction, &authorization, &id_public)?);
//! assert_eq!(open(&protected, &vault_secret)?, card_data);
//! # Ok::<(), pqc_vault::Error>(())
//! ```
//!
//! ## Tampering is always detected
//!
//! Any change to a sealed blob, or the wrong key, fails with a single generic
//! error and never a decryption oracle.
//!
//! ```
//! use pqc_vault::{generate_keypair, seal, open};
//!
//! let (public, secret) = generate_keypair()?;
//! let mut blob = seal(b"balance: 42000 EUR", &public)?;
//! let last = blob.len() - 1;
//! blob[last] ^= 0x01; // flip one bit of the authentication tag
//! assert!(open(&blob, &secret).is_err());
//! # Ok::<(), pqc_vault::Error>(())
//! ```
//!
//! ## Other industries
//!
//! The same two operations, encrypt and sign, cover many regulated sectors.
//!
//! ### Healthcare records at rest
//!
//! A clinic encrypts a medical record so that a database leak exposes nothing.
//!
//! ```
//! use pqc_vault::{generate_keypair, seal, open};
//!
//! let (clinic_public, clinic_secret) = generate_keypair()?;
//! let record = br#"{"patient":"Carlos Montano","dx":"E11.9","hba1c":7.1}"#;
//!
//! let stored = seal(record, &clinic_public)?;
//! assert_eq!(open(&stored, &clinic_secret)?, record);
//! # Ok::<(), pqc_vault::Error>(())
//! ```
//!
//! ### Legal electronic signature
//!
//! A party signs a contract. Anyone can later prove that Carlos Montano signed
//! this exact text and that it was not modified afterwards.
//!
//! ```
//! use pqc_vault::{generate_signing_keypair, sign, verify};
//!
//! let (signer_public, signer_secret) = generate_signing_keypair()?;
//! let contract = br#"{"doc":"NDA","party":"Carlos Montano","date":"2026-07-06"}"#;
//!
//! let signature = sign(contract, &signer_secret)?;
//! assert!(verify(contract, &signature, &signer_public)?);
//! # Ok::<(), pqc_vault::Error>(())
//! ```
//!
//! ### Government issued credential
//!
//! An authority stamps a credential with its signing key. A verifier checks it
//! offline with the authority public key.
//!
//! ```
//! use pqc_vault::{generate_signing_keypair, sign, verify};
//!
//! let (authority_public, authority_secret) = generate_signing_keypair()?;
//! let credential = br#"{"id":"ES-99887766","holder":"Carlos Montano"}"#;
//!
//! let stamp = sign(credential, &authority_secret)?;
//! assert!(verify(credential, &stamp, &authority_public)?);
//! # Ok::<(), pqc_vault::Error>(())
//! ```
//!
//! ### Supply chain and IoT firmware
//!
//! A vendor signs a firmware image. The device installs it only when the
//! signature checks out, which blocks tampered or fake updates.
//!
//! ```
//! use pqc_vault::{generate_signing_keypair, sign, verify};
//!
//! let (vendor_public, vendor_secret) = generate_signing_keypair()?;
//! let firmware = b"fw 2.3.1 sha256:9af3c1 released by Carlos Montano";
//!
//! let signature = sign(firmware, &vendor_secret)?;
//! assert!(verify(firmware, &signature, &vendor_public)?);
//! # Ok::<(), pqc_vault::Error>(())
//! ```
//!
//! ### Secure messaging
//!
//! A sender encrypts a message to the recipient public key. Only the holder of
//! the matching secret key can read it.
//!
//! ```
//! use pqc_vault::{generate_keypair, seal, open};
//!
//! let (recipient_public, recipient_secret) = generate_keypair()?;
//! let message = b"Carlos Montano: the audit passed, ship it.";
//!
//! let envelope = seal(message, &recipient_public)?;
//! assert_eq!(open(&envelope, &recipient_secret)?, message);
//! # Ok::<(), pqc_vault::Error>(())
//! ```
//!
//! ## Upgrading from 0.1.x
//!
//! Everything 0.1.x produced keeps working: its key blobs, its sealed messages
//! and its signatures are still opened and verified. What changes is what a
//! 0.2 build *writes* by default, which a 0.1.x build cannot read:
//!
//! * [`seal`] writes suite 2. Until every reader runs 0.2 or newer, call
//!   [`seal_v1`].
//! * [`generate_signing_keypair`] makes hybrid keys. For verifiers still on
//!   0.1.x, call [`generate_signing_keypair_ml_dsa`]. Existing ML-DSA-only
//!   keys keep signing exactly as before.
//!
//! Upgrade the readers and verifiers first, then the writers and signers.
//!
//! ## Key custody
//!
//! This crate does not store keys. The secret keys are the sensitive material.
//! Keep them in a secure enclave, an HSM or a KMS, never next to the ciphertext
//! and never in logs. Randomness comes from the operating system CSPRNG.
//!
//! ## Backend
//!
//! * ML-KEM-768 (FIPS 203) via `libcrux-ml-kem`, formally verified (hax/F*).
//! * ML-DSA-65 (FIPS 204) via `libcrux-ml-dsa`, formally verified.
//! * X25519 via `x25519-dalek`, Ed25519 via `ed25519-dalek`, AES-256-GCM via
//!   `aes-gcm`, HKDF-SHA256 via `hkdf` and `sha2`.

mod error;
mod format;
mod hybrid;
mod keys;
mod rng;
mod sign;

pub use error::{Error, Result};
pub use hybrid::{open, open_with_aad, seal, seal_v1, seal_with_aad};
pub use keys::generate_keypair;
pub use sign::{
    ensure_valid, ensure_valid_with_context, generate_signing_keypair,
    generate_signing_keypair_ml_dsa, sign, sign_with_context, verify, verify_with_context,
};

/// Recompute the public-key blob that belongs to a secret-key blob.
///
/// Works for encryption secret keys and for hybrid signing secret keys. Use it
/// to recover a lost public key, or to check that a public key you were handed
/// really pairs with a secret key you hold.
///
/// Returns [`Error::Unsupported`] for an ML-DSA-only (0.1.x) signing key,
/// whose public key cannot be recomputed from the stored secret, and
/// [`Error::InvalidKey`] for anything that is not a secret-key blob.
///
/// # Example
///
/// ```
/// use pqc_vault::{generate_keypair, generate_signing_keypair, public_key_from_secret};
///
/// let (vault_public, vault_secret) = generate_keypair()?;
/// assert_eq!(public_key_from_secret(&vault_secret)?, vault_public);
///
/// let (id_public, id_secret) = generate_signing_keypair()?;
/// assert_eq!(public_key_from_secret(&id_secret)?, id_public);
/// # Ok::<(), pqc_vault::Error>(())
/// ```
pub fn public_key_from_secret(secret_blob: &[u8]) -> Result<Vec<u8>> {
    match keys::key_type(secret_blob)? {
        keys::KT_KEM_SECRET => hybrid::kem_public_from_secret(secret_blob),
        keys::KT_HSIGN_SECRET => sign::hybrid_public_from_secret(secret_blob),
        keys::KT_SIGN_SECRET => {
            keys::check_header(secret_blob, keys::KT_SIGN_SECRET, sign::SIGN_SECRET_BLOB)?;
            Err(Error::Unsupported)
        }
        _ => Err(Error::InvalidKey),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_blob_sizes_match_spec() {
        let (pk, sk) = generate_keypair().unwrap();
        assert_eq!(pk.len(), keys::KEM_PUBLIC_BLOB);
        assert_eq!(sk.len(), keys::KEM_SECRET_BLOB);
        assert_eq!(&pk[0..4], b"PQCK");
        assert_eq!(pk[5], keys::KT_KEM_PUBLIC);
        assert_eq!(sk[5], keys::KT_KEM_SECRET);
    }

    #[test]
    fn seal_open_roundtrip() {
        let (pk, sk) = generate_keypair().unwrap();
        let msg = b"customer PII: dni=12345678Z iban=ES91...";
        let sealed = seal(msg, &pk).unwrap();
        let opened = open(&sealed, &sk).unwrap();
        assert_eq!(opened, msg);
    }

    #[test]
    fn roundtrip_empty_and_large() {
        let (pk, sk) = generate_keypair().unwrap();
        for size in [0usize, 1, 16, 1024, 100_000] {
            let msg = vec![0xABu8; size];
            let sealed = seal(&msg, &pk).unwrap();
            assert_eq!(open(&sealed, &sk).unwrap(), msg);
        }
    }

    #[test]
    fn sealed_has_expected_header() {
        let (pk, _sk) = generate_keypair().unwrap();
        let sealed = seal(b"x", &pk).unwrap();
        assert_eq!(&sealed[0..4], b"PQCV");
        assert_eq!(sealed[4], 1); // version
        assert_eq!(sealed[5], 2); // suite
        assert_eq!(sealed[6], 0); // flags
                                  // header + tag + 1 byte payload
        assert_eq!(sealed.len(), format::HEADER_LEN + format::TAG_LEN + 1);
    }

    #[test]
    fn wrong_key_fails_to_open() {
        let (pk, _sk) = generate_keypair().unwrap();
        let (_pk2, sk2) = generate_keypair().unwrap();
        let sealed = seal(b"secret", &pk).unwrap();
        assert_eq!(open(&sealed, &sk2), Err(Error::DecryptionFailed));
    }

    #[test]
    fn tampered_body_fails() {
        let (pk, sk) = generate_keypair().unwrap();
        let mut sealed = seal(b"secret message", &pk).unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01; // flip a tag bit
        assert_eq!(open(&sealed, &sk), Err(Error::DecryptionFailed));
    }

    #[test]
    fn tampered_header_fails() {
        let (pk, sk) = generate_keypair().unwrap();
        let mut sealed = seal(b"secret", &pk).unwrap();
        sealed[10] ^= 0x01; // flip a byte inside the ML-KEM ciphertext (AAD)
        assert_eq!(open(&sealed, &sk), Err(Error::DecryptionFailed));
    }

    #[test]
    fn bad_magic_is_invalid_ciphertext() {
        let (pk, sk) = generate_keypair().unwrap();
        let mut sealed = seal(b"secret", &pk).unwrap();
        sealed[0] ^= 0xFF;
        assert_eq!(open(&sealed, &sk), Err(Error::InvalidCiphertext));
    }

    #[test]
    fn truncated_is_invalid_ciphertext() {
        let (pk, sk) = generate_keypair().unwrap();
        let sealed = seal(b"secret", &pk).unwrap();
        assert_eq!(open(&sealed[..10], &sk), Err(Error::InvalidCiphertext));
    }

    #[test]
    fn public_key_rejected_as_secret() {
        let (pk, _sk) = generate_keypair().unwrap();
        let sealed = seal(b"secret", &pk).unwrap();
        // passing the public blob where a secret is expected must fail cleanly
        assert_eq!(open(&sealed, &pk), Err(Error::InvalidKey));
    }

    // ---- signatures (ML-DSA-65) ----

    #[test]
    fn signing_keypair_blob_sizes() {
        let (pk, sk) = generate_signing_keypair().unwrap();
        assert_eq!(pk.len(), sign::HSIGN_PUBLIC_BLOB);
        assert_eq!(sk.len(), sign::HSIGN_SECRET_BLOB);
        assert_eq!(&pk[0..4], b"PQCK");
        assert_eq!(pk[5], keys::KT_HSIGN_PUBLIC);
        assert_eq!(sk[5], keys::KT_HSIGN_SECRET);

        let (pk, sk) = generate_signing_keypair_ml_dsa().unwrap();
        assert_eq!(pk.len(), sign::SIGN_PUBLIC_BLOB);
        assert_eq!(sk.len(), sign::SIGN_SECRET_BLOB);
        assert_eq!(pk[5], keys::KT_SIGN_PUBLIC);
        assert_eq!(sk[5], keys::KT_SIGN_SECRET);
    }

    #[test]
    fn sign_verify_roundtrip() {
        let (pk, sk) = generate_signing_keypair().unwrap();
        let msg = b"transfer 1000 EUR to IBAN ES91...";
        let sig = sign(msg, &sk).unwrap();
        assert_eq!(&sig[0..4], b"PQCS");
        assert_eq!(verify(msg, &sig, &pk), Ok(true));
    }

    #[test]
    fn verify_rejects_wrong_message() {
        let (pk, sk) = generate_signing_keypair().unwrap();
        let sig = sign(b"original", &sk).unwrap();
        assert_eq!(verify(b"tampered", &sig, &pk), Ok(false));
    }

    #[test]
    fn verify_rejects_wrong_key() {
        let (_pk, sk) = generate_signing_keypair().unwrap();
        let (pk2, _sk2) = generate_signing_keypair().unwrap();
        let sig = sign(b"msg", &sk).unwrap();
        assert_eq!(verify(b"msg", &sig, &pk2), Ok(false));
    }

    #[test]
    fn verify_rejects_tampered_signature() {
        let (pk, sk) = generate_signing_keypair().unwrap();
        let mut sig = sign(b"msg", &sk).unwrap();
        let last = sig.len() - 1;
        sig[last] ^= 0x01;
        assert_eq!(verify(b"msg", &sig, &pk), Ok(false));
    }

    #[test]
    fn verify_rejects_malformed_signature_blob() {
        let (pk, _sk) = generate_signing_keypair().unwrap();
        assert_eq!(verify(b"msg", b"not a signature", &pk), Ok(false));
    }

    #[test]
    fn verify_rejects_malformed_public_key() {
        let (_pk, sk) = generate_signing_keypair().unwrap();
        let sig = sign(b"msg", &sk).unwrap();
        // a KEM public key (wrong keytype) must not be accepted as a verify key
        let (kem_pk, _kem_sk) = generate_keypair().unwrap();
        assert_eq!(verify(b"msg", &sig, &kem_pk), Err(Error::InvalidKey));
    }

    #[test]
    fn signing_secret_rejected_as_kem_secret() {
        // cross-type misuse: a signing secret must not open a sealed message
        let (kem_pk, _kem_sk) = generate_keypair().unwrap();
        let (_spk, ssk) = generate_signing_keypair().unwrap();
        let sealed = seal(b"x", &kem_pk).unwrap();
        assert_eq!(open(&sealed, &ssk), Err(Error::InvalidKey));
    }
}
