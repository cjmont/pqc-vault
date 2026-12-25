//! Input-validation and fail-closed behaviour of `seal` / `open`.
//!
//! `reference_seal` is an independent re-implementation of the suite-1 construction straight from the
//! primitives. It serves two purposes: it cross-checks the library against its own specification (what
//! the reference seals, the library must open), and it lets the tests build adversarial messages that
//! the library itself would never produce.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use libcrux_ml_kem::mlkem768::{self, MlKem768PublicKey};
use pqc_vault::{generate_keypair, open, seal, Error};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

const HDR: usize = 6; // "PQCK" | version | keytype
const X25519_LEN: usize = 32;
const MLKEM_PK: usize = 1184;
const MLKEM_DK_PKE: usize = 1152;

/// The seven low-order points of Curve25519 in their canonical little-endian encoding (orders 1, 2, 4
/// and 8, including the non-canonical p and p+1 aliases).
const LOW_ORDER_POINTS: [&str; 7] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

fn arr32(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str).unwrap().try_into().unwrap()
}

/// Every low-order point, plus the same point with bit 255 set (X25519 ignores that bit).
fn low_order_points() -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    for p in LOW_ORDER_POINTS {
        let p = arr32(p);
        let mut high = p;
        high[31] |= 0x80;
        out.push(p);
        out.push(high);
    }
    out
}

/// Suite-1 `seal`, written from the specification with explicit randomness. `x25519` overrides the
/// ephemeral public key and the Diffie-Hellman result, to forge what a cheating sender would send.
fn reference_seal(
    recipient_public: &[u8],
    data: &[u8],
    eph_sk: [u8; 32],
    enc_rand: [u8; 32],
    nonce: [u8; 12],
    x25519: Option<([u8; 32], [u8; 32])>,
) -> Vec<u8> {
    let recipient_x: [u8; 32] = recipient_public[HDR..HDR + X25519_LEN].try_into().unwrap();
    let recipient_kem: [u8; MLKEM_PK] = recipient_public[HDR + X25519_LEN..].try_into().unwrap();

    let (eph_pk, x_ss) = x25519.unwrap_or_else(|| {
        let eph = StaticSecret::from(eph_sk);
        let ss = eph.diffie_hellman(&PublicKey::from(recipient_x));
        (*PublicKey::from(&eph).as_bytes(), *ss.as_bytes())
    });
    let (kem_ct, kem_ss) = mlkem768::encapsulate(&MlKem768PublicKey::from(recipient_kem), enc_rand);

    let mut ikm = Vec::new();
    ikm.extend_from_slice(&kem_ss);
    ikm.extend_from_slice(&x_ss);
    let mut info = b"pqc-vault/v1/seal".to_vec();
    info.push(1);
    info.extend_from_slice(kem_ct.as_ref());
    info.extend_from_slice(&eph_pk);
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"pqc-vault/v1/salt"), &ikm)
        .expand(&info, &mut key)
        .unwrap();

    let mut out = b"PQCV".to_vec();
    out.extend_from_slice(&[1, 1, 0]); // version, suite, flags
    out.extend_from_slice(kem_ct.as_ref());
    out.extend_from_slice(&eph_pk);
    out.extend_from_slice(&nonce);
    let body = Aes256Gcm::new_from_slice(&key)
        .unwrap()
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: data,
                aad: &out,
            },
        )
        .unwrap();
    out.extend_from_slice(&body);
    out
}

#[test]
fn library_opens_what_the_reference_implementation_seals() {
    let (pk, sk) = generate_keypair().unwrap();
    for (i, msg) in [&b""[..], b"x", &[0xA5u8; 4097]].into_iter().enumerate() {
        let sealed = reference_seal(&pk, msg, [i as u8 + 1; 32], [0x42; 32], [7; 12], None);
        assert_eq!(open(&sealed, &sk).unwrap(), msg);
    }
}

#[test]
fn seal_rejects_mlkem_key_that_fails_the_fips203_modulus_check() {
    let (mut pk, _sk) = generate_keypair().unwrap();
    // Set every 12-bit coefficient to 0xFFF, above q = 3329.
    for b in pk[HDR + X25519_LEN..HDR + X25519_LEN + 1152].iter_mut() {
        *b = 0xFF;
    }
    assert_eq!(seal(b"x", &pk), Err(Error::InvalidKey));
}

#[test]
fn seal_rejects_a_single_unreduced_coefficient() {
    let (mut pk, _sk) = generate_keypair().unwrap();
    // First coefficient = 3329 (q itself): 12 bits little-endian across bytes 0 and 1.
    let at = HDR + X25519_LEN;
    pk[at] = 0x01;
    pk[at + 1] = (pk[at + 1] & 0xF0) | 0x0D;
    assert_eq!(seal(b"x", &pk), Err(Error::InvalidKey));
}

#[test]
fn seal_rejects_every_low_order_x25519_point() {
    let (pk, _sk) = generate_keypair().unwrap();
    for point in low_order_points() {
        let mut bad = pk.clone();
        bad[HDR..HDR + X25519_LEN].copy_from_slice(&point);
        assert_eq!(
            seal(b"x", &bad),
            Err(Error::InvalidKey),
            "accepted low-order point {}",
            hex::encode(point)
        );
    }
}

#[test]
fn open_rejects_a_forged_message_with_a_low_order_ephemeral_key() {
    let (pk, sk) = generate_keypair().unwrap();
    for point in low_order_points() {
        // A cheating sender picks a low-order ephemeral key, so it knows the X25519 result is all
        // zero without holding any secret, and builds an otherwise valid message around it.
        let forged = reference_seal(
            &pk,
            b"forged",
            [1; 32],
            [2; 32],
            [3; 12],
            Some((point, [0u8; 32])),
        );
        assert_eq!(
            open(&forged, &sk),
            Err(Error::DecryptionFailed),
            "opened a message with low-order ephemeral key {}",
            hex::encode(point)
        );
    }
}

#[test]
fn open_rejects_a_secret_key_that_fails_the_fips203_hash_check() {
    let (pk, sk) = generate_keypair().unwrap();
    let sealed = seal(b"x", &pk).unwrap();
    // ML-KEM dk = dk_pke | ek | H(ek) | z. Break H(ek), then separately break ek.
    let ek_at = HDR + X25519_LEN + MLKEM_DK_PKE;
    for offset in [ek_at, ek_at + MLKEM_PK] {
        let mut bad = sk.clone();
        bad[offset] ^= 0x01;
        assert_eq!(open(&sealed, &bad), Err(Error::InvalidKey));
    }
}

#[test]
fn open_with_a_different_valid_key_is_a_uniform_decryption_failure() {
    let (pk, _sk) = generate_keypair().unwrap();
    let (_pk2, sk2) = generate_keypair().unwrap();
    let sealed = seal(b"x", &pk).unwrap();
    assert_eq!(open(&sealed, &sk2), Err(Error::DecryptionFailed));
}

#[test]
fn every_single_bit_flip_in_a_sealed_message_is_rejected() {
    let (pk, sk) = generate_keypair().unwrap();
    let sealed = seal(b"twelve bytes", &pk).unwrap();
    for byte in 0..sealed.len() {
        for bit in 0..8 {
            let mut bad = sealed.clone();
            bad[byte] ^= 1 << bit;
            assert!(open(&bad, &sk).is_err(), "flip at byte {byte} bit {bit}");
        }
    }
}

#[test]
fn truncation_and_extension_are_rejected() {
    let (pk, sk) = generate_keypair().unwrap();
    let sealed = seal(b"payload", &pk).unwrap();
    for len in 0..sealed.len() {
        assert!(open(&sealed[..len], &sk).is_err(), "truncated to {len}");
    }
    let mut longer = sealed.clone();
    longer.push(0);
    assert_eq!(open(&longer, &sk), Err(Error::DecryptionFailed));
}

/// Flip every single bit of a secret key. The key must stop working, except for the bits that the
/// primitives themselves ignore: the five bits X25519 clamps away, and the ML-KEM implicit-rejection
/// seed `z`, which is only used to answer an invalid ciphertext. Those leave an equivalent key that
/// returns the same plaintext. No flipped bit ever yields a different plaintext.
#[test]
fn every_single_bit_flip_in_a_secret_key_breaks_it_or_leaves_it_equivalent() {
    let (pk, sk) = generate_keypair().unwrap();
    let sealed = seal(b"payload", &pk).unwrap();
    let z_start = sk.len() - 32;

    for byte in 0..sk.len() {
        for bit in 0..8 {
            let mut flipped = sk.clone();
            flipped[byte] ^= 1 << bit;
            let clamped_away =
                (byte == HDR && bit < 3) || (byte == HDR + X25519_LEN - 1 && bit >= 6);
            let ignored = clamped_away || byte >= z_start;
            match open(&sealed, &flipped) {
                Ok(plaintext) => {
                    assert_eq!(plaintext, b"payload");
                    assert!(
                        ignored,
                        "byte {byte} bit {bit} flipped and the key still works"
                    );
                }
                Err(_) => assert!(!ignored, "byte {byte} bit {bit} is expected to be ignored"),
            }
        }
    }
}
