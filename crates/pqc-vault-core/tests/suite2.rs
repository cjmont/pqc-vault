//! Suite 2: recipient-key binding and associated data for `seal` / `open`, and hybrid
//! Ed25519 + ML-DSA-65 signatures with an application context.
//!
//! Where it matters the tests do not trust the library to check itself: `reference_seal_v2` and
//! `reference_verify_halves` re-implement the constructions from the primitives, following the module
//! documentation, and are compared against what the library produces and accepts.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use hkdf::Hkdf;
use libcrux_ml_dsa::ml_dsa_65::{self, MLDSA65Signature, MLDSA65VerificationKey};
use libcrux_ml_kem::mlkem768::{self, MlKem768PublicKey};
use pqc_vault::{
    generate_keypair, generate_signing_keypair, generate_signing_keypair_ml_dsa, open,
    open_with_aad, public_key_from_secret, seal, seal_v1, seal_with_aad, sign, sign_with_context,
    verify, verify_with_context, Error,
};
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{PublicKey, StaticSecret};

const HDR: usize = 6;
const SUITE_AT: usize = 5;
const ED_SIG: usize = 64;
const MLDSA_SIG: usize = 3309;
const MLDSA_PK: usize = 1952;

// ------------------------------------------------------------------ seal / open

/// Suite-2 `seal` from the specification, with explicit randomness. `bound_key` is the public-key
/// blob whose hash goes into the key derivation (normally the recipient's own).
fn reference_seal_v2(
    recipient_public: &[u8],
    bound_key: &[u8],
    data: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    let recipient_x: [u8; 32] = recipient_public[HDR..HDR + 32].try_into().unwrap();
    let recipient_kem: [u8; 1184] = recipient_public[HDR + 32..].try_into().unwrap();

    let eph = StaticSecret::from([0x11; 32]);
    let eph_pk = *PublicKey::from(&eph).as_bytes();
    let x_ss = eph.diffie_hellman(&PublicKey::from(recipient_x));
    let (kem_ct, kem_ss) =
        mlkem768::encapsulate(&MlKem768PublicKey::from(recipient_kem), [0x22; 32]);

    let mut ikm = kem_ss.to_vec();
    ikm.extend_from_slice(x_ss.as_bytes());
    let mut info = b"pqc-vault/v2/seal".to_vec();
    info.push(2);
    info.extend_from_slice(kem_ct.as_ref());
    info.extend_from_slice(&eph_pk);
    info.extend_from_slice(&Sha256::digest(bound_key));
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"pqc-vault/v2/salt"), &ikm)
        .expand(&info, &mut key)
        .unwrap();

    let nonce = [0x33u8; 12];
    let mut out = b"PQCV".to_vec();
    out.extend_from_slice(&[1, 2, 0]); // version, suite, flags
    out.extend_from_slice(kem_ct.as_ref());
    out.extend_from_slice(&eph_pk);
    out.extend_from_slice(&nonce);
    let mut ad = out.clone();
    ad.extend_from_slice(aad);
    let body = Aes256Gcm::new_from_slice(&key)
        .unwrap()
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: data,
                aad: &ad,
            },
        )
        .unwrap();
    out.extend_from_slice(&body);
    out
}

#[test]
fn seal_writes_suite_2_and_seal_v1_writes_suite_1() {
    let (pk, sk) = generate_keypair().unwrap();
    let v2 = seal(b"data", &pk).unwrap();
    let v1 = seal_v1(b"data", &pk).unwrap();
    assert_eq!(v2[SUITE_AT], 2);
    assert_eq!(v1[SUITE_AT], 1);
    assert_eq!(v1.len(), v2.len());
    assert_eq!(open(&v2, &sk).unwrap(), b"data");
    assert_eq!(open(&v1, &sk).unwrap(), b"data");
}

#[test]
fn library_opens_what_the_reference_implementation_seals() {
    let (pk, sk) = generate_keypair().unwrap();
    let sealed = reference_seal_v2(&pk, &pk, b"by the book", b"");
    assert_eq!(open(&sealed, &sk).unwrap(), b"by the book");

    let sealed = reference_seal_v2(&pk, &pk, b"by the book", b"record:42");
    assert_eq!(
        open_with_aad(&sealed, &sk, b"record:42").unwrap(),
        b"by the book"
    );
}

#[test]
fn a_message_only_opens_under_the_key_it_was_bound_to() {
    let (pk, sk) = generate_keypair().unwrap();
    let (other_pk, _) = generate_keypair().unwrap();

    // Same recipient key material, but the key derivation was bound to another key blob.
    let sealed = reference_seal_v2(&pk, &other_pk, b"x", b"");
    assert_eq!(open(&sealed, &sk), Err(Error::DecryptionFailed));

    // An alias of the recipient's X25519 key (bit 255 set, which X25519 ignores) gives the same
    // Diffie-Hellman result but is a different blob: suite 2 does not open it.
    let mut alias = pk.clone();
    alias[HDR + 31] |= 0x80;
    let sealed = reference_seal_v2(&pk, &alias, b"x", b"");
    assert_eq!(open(&sealed, &sk), Err(Error::DecryptionFailed));
}

#[test]
fn seal_rejects_non_canonical_x25519_public_keys() {
    let (pk, _sk) = generate_keypair().unwrap();

    let mut high_bit = pk.clone();
    high_bit[HDR + 31] |= 0x80;
    assert_eq!(seal(b"x", &high_bit), Err(Error::InvalidKey));
    assert_eq!(seal_v1(b"x", &high_bit), Err(Error::InvalidKey));

    // u = p + 2: the same point as u = 2, written above the field modulus.
    let mut above_p = pk.clone();
    above_p[HDR..HDR + 32].copy_from_slice(&[0xff; 32]);
    above_p[HDR] = 0xef;
    above_p[HDR + 31] = 0x7f;
    assert_eq!(seal(b"x", &above_p), Err(Error::InvalidKey));
}

#[test]
fn associated_data_must_match_exactly() {
    let (pk, sk) = generate_keypair().unwrap();
    let sealed = seal_with_aad(b"card", &pk, b"customer:1/pan").unwrap();

    assert_eq!(
        open_with_aad(&sealed, &sk, b"customer:1/pan").unwrap(),
        b"card"
    );
    for wrong in [
        &b"customer:2/pan"[..],
        b"customer:1/pa",
        b"customer:1/pan ",
        b"",
    ] {
        assert_eq!(
            open_with_aad(&sealed, &sk, wrong),
            Err(Error::DecryptionFailed)
        );
    }
    assert_eq!(open(&sealed, &sk), Err(Error::DecryptionFailed));

    // No associated data and empty associated data are the same thing.
    let plain = seal(b"card", &pk).unwrap();
    assert_eq!(open_with_aad(&plain, &sk, b"").unwrap(), b"card");
    assert_eq!(
        open_with_aad(&plain, &sk, b"anything"),
        Err(Error::DecryptionFailed)
    );
}

#[test]
fn associated_data_is_not_stored_in_the_message() {
    let (pk, _sk) = generate_keypair().unwrap();
    let with = seal_with_aad(b"data", &pk, &[0xAB; 500]).unwrap();
    let without = seal(b"data", &pk).unwrap();
    assert_eq!(with.len(), without.len());
}

#[test]
fn a_suite_1_message_never_satisfies_a_request_for_associated_data() {
    let (pk, sk) = generate_keypair().unwrap();
    let legacy = seal_v1(b"data", &pk).unwrap();
    assert_eq!(open(&legacy, &sk).unwrap(), b"data");
    assert_eq!(
        open_with_aad(&legacy, &sk, b"record:42"),
        Err(Error::DecryptionFailed)
    );
}

#[test]
fn the_suite_byte_cannot_be_rewritten() {
    let (pk, sk) = generate_keypair().unwrap();
    let mut downgraded = seal(b"data", &pk).unwrap();
    downgraded[SUITE_AT] = 1;
    assert_eq!(open(&downgraded, &sk), Err(Error::DecryptionFailed));

    let mut upgraded = seal_v1(b"data", &pk).unwrap();
    upgraded[SUITE_AT] = 2;
    assert_eq!(open(&upgraded, &sk), Err(Error::DecryptionFailed));

    let mut unknown = seal(b"data", &pk).unwrap();
    unknown[SUITE_AT] = 3;
    assert_eq!(open(&unknown, &sk), Err(Error::InvalidCiphertext));
}

#[test]
fn every_single_bit_flip_in_a_suite_2_message_is_rejected() {
    let (pk, sk) = generate_keypair().unwrap();
    let sealed = seal_with_aad(b"twelve bytes", &pk, b"ctx").unwrap();
    for byte in 0..sealed.len() {
        for bit in 0..8 {
            let mut bad = sealed.clone();
            bad[byte] ^= 1 << bit;
            assert!(
                open_with_aad(&bad, &sk, b"ctx").is_err(),
                "flip at byte {byte} bit {bit}"
            );
        }
    }
}

#[test]
fn public_key_is_recomputed_from_the_secret_key() {
    let (pk, sk) = generate_keypair().unwrap();
    assert_eq!(public_key_from_secret(&sk).unwrap(), pk);

    let (spk, ssk) = generate_signing_keypair().unwrap();
    assert_eq!(public_key_from_secret(&ssk).unwrap(), spk);

    let (_lpk, lsk) = generate_signing_keypair_ml_dsa().unwrap();
    assert_eq!(public_key_from_secret(&lsk), Err(Error::Unsupported));

    assert_eq!(public_key_from_secret(&pk), Err(Error::InvalidKey));
    assert_eq!(public_key_from_secret(&spk), Err(Error::InvalidKey));
    assert_eq!(public_key_from_secret(b""), Err(Error::InvalidKey));
    assert_eq!(public_key_from_secret(&sk[..100]), Err(Error::InvalidKey));
}

/// The library derives the ML-DSA key through libcrux's portable entry point, which writes into a
/// buffer the library wipes. The platform-optimised default entry point must give the same key
/// pair, and the Ed25519 half must be the key of its seed.
#[test]
fn hybrid_keys_are_the_keys_the_primitives_derive_from_the_seeds() {
    for _ in 0..8 {
        let (public, secret) = generate_signing_keypair().unwrap();
        let ed_seed: [u8; 32] = secret[HDR..HDR + 32].try_into().unwrap();
        let mldsa_seed: [u8; 32] = secret[HDR + 32..].try_into().unwrap();

        let ed_public = ed25519_dalek::SigningKey::from_bytes(&ed_seed).verifying_key();
        assert_eq!(&public[HDR..HDR + 32], ed_public.as_bytes());

        let expected = ml_dsa_65::generate_key_pair(mldsa_seed);
        assert_eq!(&public[HDR + 32..], expected.verification_key.as_slice());

        // A signature made with the library's copy of the signing key verifies under that
        // independently derived public key, with the raw primitives.
        let message = b"same key pair";
        let signature = sign(message, &secret).unwrap();
        assert_eq!(
            reference_verify_halves(message, &signature, &public, b""),
            (true, true)
        );
    }
}

// ------------------------------------------------------------------ signatures

/// Split a hybrid signature and a hybrid public key and check each half with its own primitive,
/// against `M'` rebuilt from the specification. Returns `(ed25519_ok, ml_dsa_ok)`.
fn reference_verify_halves(
    message: &[u8],
    signature: &[u8],
    public: &[u8],
    context: &[u8],
) -> (bool, bool) {
    assert_eq!(&signature[..HDR], b"PQCS\x01\x02");
    assert_eq!(signature.len(), HDR + ED_SIG + MLDSA_SIG);
    assert_eq!(&public[..HDR], b"PQCK\x01\x05");
    assert_eq!(public.len(), HDR + 32 + MLDSA_PK);

    let mut m = b"pqc-vault/v2/hybrid-sign".to_vec();
    m.push(context.len() as u8);
    m.extend_from_slice(context);
    m.extend_from_slice(&Sha256::digest(public));
    m.extend_from_slice(&Sha512::digest(message));

    let ed_pk: [u8; 32] = public[HDR..HDR + 32].try_into().unwrap();
    let ed_sig: [u8; ED_SIG] = signature[HDR..HDR + ED_SIG].try_into().unwrap();
    let ed_ok = EdVerifyingKey::from_bytes(&ed_pk)
        .unwrap()
        .verify_strict(&m, &EdSignature::from_bytes(&ed_sig))
        .is_ok();

    let dsa_pk: [u8; MLDSA_PK] = public[HDR + 32..].try_into().unwrap();
    let dsa_sig: [u8; MLDSA_SIG] = signature[HDR + ED_SIG..].try_into().unwrap();
    let dsa_ok = ml_dsa_65::verify(
        &MLDSA65VerificationKey::new(dsa_pk),
        &m,
        b"pqc-vault/v2/sign",
        &MLDSA65Signature::new(dsa_sig),
    )
    .is_ok();

    (ed_ok, dsa_ok)
}

#[test]
fn hybrid_signature_roundtrip_and_sizes() {
    let (pk, sk) = generate_signing_keypair().unwrap();
    assert_eq!(pk.len(), 6 + 32 + 1952);
    assert_eq!(sk.len(), 6 + 32 + 32);

    let sig = sign(b"message", &sk).unwrap();
    assert_eq!(sig.len(), 6 + 64 + 3309);
    assert_eq!(&sig[..6], b"PQCS\x01\x02");
    assert_eq!(verify(b"message", &sig, &pk), Ok(true));
    assert_eq!(verify(b"messagf", &sig, &pk), Ok(false));
    assert_eq!(verify(b"", &sig, &pk), Ok(false));
}

#[test]
fn both_halves_of_a_library_signature_verify_with_the_raw_primitives() {
    let (pk, sk) = generate_signing_keypair().unwrap();
    for (msg, ctx) in [
        (&b""[..], &b""[..]),
        (b"transfer 250 EUR", b"transfer/v1"),
        (&[7u8; 10_000], &[9u8; 255]),
    ] {
        let sig = sign_with_context(msg, &sk, ctx).unwrap();
        assert_eq!(reference_verify_halves(msg, &sig, &pk, ctx), (true, true));
        // And neither half verifies for another message or another context.
        assert_eq!(
            reference_verify_halves(b"other", &sig, &pk, ctx),
            (false, false)
        );
        assert_eq!(
            reference_verify_halves(msg, &sig, &pk, b"other"),
            (false, false)
        );
    }
}

#[test]
fn a_signature_needs_both_halves_to_be_valid() {
    let (pk, sk) = generate_signing_keypair().unwrap();
    let sig_a = sign(b"message a", &sk).unwrap();
    let sig_b = sign(b"message b", &sk).unwrap();

    // Valid Ed25519 half for "a" with a valid ML-DSA half for "b", and the other way round.
    let mut ed_a_dsa_b = sig_a[..HDR + ED_SIG].to_vec();
    ed_a_dsa_b.extend_from_slice(&sig_b[HDR + ED_SIG..]);
    let mut ed_b_dsa_a = sig_b[..HDR + ED_SIG].to_vec();
    ed_b_dsa_a.extend_from_slice(&sig_a[HDR + ED_SIG..]);

    assert_eq!(
        reference_verify_halves(b"message a", &ed_a_dsa_b, &pk, b""),
        (true, false)
    );
    assert_eq!(
        reference_verify_halves(b"message a", &ed_b_dsa_a, &pk, b""),
        (false, true)
    );
    for msg in [&b"message a"[..], b"message b"] {
        assert_eq!(verify(msg, &ed_a_dsa_b, &pk), Ok(false));
        assert_eq!(verify(msg, &ed_b_dsa_a, &pk), Ok(false));
    }
}

#[test]
fn halves_cannot_be_mixed_between_two_keys() {
    let (pk_1, sk_1) = generate_signing_keypair().unwrap();
    let (pk_2, sk_2) = generate_signing_keypair().unwrap();

    // A key assembled from the Ed25519 half of one key and the ML-DSA half of another.
    let mut mixed_pk = pk_1[..HDR + 32].to_vec();
    mixed_pk.extend_from_slice(&pk_2[HDR + 32..]);
    let sig_1 = sign(b"m", &sk_1).unwrap();
    let sig_2 = sign(b"m", &sk_2).unwrap();
    let mut mixed_sig = sig_1[..HDR + ED_SIG].to_vec();
    mixed_sig.extend_from_slice(&sig_2[HDR + ED_SIG..]);

    // Each half was made by the right component key, but for a different hybrid public key.
    assert_eq!(verify(b"m", &mixed_sig, &mixed_pk), Ok(false));
    assert_eq!(verify(b"m", &sig_1, &mixed_pk), Ok(false));
    assert_eq!(verify(b"m", &sig_2, &mixed_pk), Ok(false));
}

#[test]
fn the_ml_dsa_half_does_not_verify_as_a_standalone_signature() {
    let (pk, sk) = generate_signing_keypair().unwrap();
    let sig = sign(b"message", &sk).unwrap();

    // Re-wrap the ML-DSA halves as a 0.1.x public key and signature.
    let mut stripped_pk = b"PQCK\x01\x03".to_vec();
    stripped_pk.extend_from_slice(&pk[HDR + 32..]);
    let mut stripped_sig = b"PQCS\x01\x01".to_vec();
    stripped_sig.extend_from_slice(&sig[HDR + ED_SIG..]);

    assert_eq!(verify(b"message", &stripped_sig, &stripped_pk), Ok(false));
}

#[test]
fn context_separates_signatures() {
    let (pk, sk) = generate_signing_keypair().unwrap();
    let sig = sign_with_context(b"4f2a9c", &sk, b"login").unwrap();

    assert_eq!(
        verify_with_context(b"4f2a9c", &sig, &pk, b"login"),
        Ok(true)
    );
    assert_eq!(
        verify_with_context(b"4f2a9c", &sig, &pk, b"transfer"),
        Ok(false)
    );
    assert_eq!(verify_with_context(b"4f2a9c", &sig, &pk, b""), Ok(false));
    assert_eq!(verify(b"4f2a9c", &sig, &pk), Ok(false));

    // The context/message boundary cannot be shifted.
    let sig = sign_with_context(b"bc", &sk, b"a").unwrap();
    assert_eq!(verify_with_context(b"c", &sig, &pk, b"ab"), Ok(false));
}

#[test]
fn context_length_limit() {
    let (pk, sk) = generate_signing_keypair().unwrap();
    let longest = [1u8; 255];
    let sig = sign_with_context(b"m", &sk, &longest).unwrap();
    assert_eq!(verify_with_context(b"m", &sig, &pk, &longest), Ok(true));

    let too_long = [1u8; 256];
    assert_eq!(
        sign_with_context(b"m", &sk, &too_long),
        Err(Error::ContextTooLong)
    );
    assert_eq!(
        verify_with_context(b"m", &sig, &pk, &too_long),
        Err(Error::ContextTooLong)
    );
}

#[test]
fn ml_dsa_only_keys_keep_working_and_refuse_a_context() {
    let (pk, sk) = generate_signing_keypair_ml_dsa().unwrap();
    let sig = sign(b"message", &sk).unwrap();
    assert_eq!(&sig[..6], b"PQCS\x01\x01");
    assert_eq!(sig.len(), 6 + 3309);
    assert_eq!(verify(b"message", &sig, &pk), Ok(true));

    assert_eq!(
        sign_with_context(b"message", &sk, b"login"),
        Err(Error::Unsupported)
    );
    assert_eq!(
        verify_with_context(b"message", &sig, &pk, b"login"),
        Ok(false)
    );
}

#[test]
fn signatures_and_keys_of_different_kinds_do_not_mix() {
    let (hybrid_pk, hybrid_sk) = generate_signing_keypair().unwrap();
    let (legacy_pk, legacy_sk) = generate_signing_keypair_ml_dsa().unwrap();
    let hybrid_sig = sign(b"m", &hybrid_sk).unwrap();
    let legacy_sig = sign(b"m", &legacy_sk).unwrap();

    assert_eq!(verify(b"m", &hybrid_sig, &legacy_pk), Ok(false));
    assert_eq!(verify(b"m", &legacy_sig, &hybrid_pk), Ok(false));

    // Wrong kind of key altogether.
    let (kem_pk, kem_sk) = generate_keypair().unwrap();
    assert_eq!(verify(b"m", &hybrid_sig, &kem_pk), Err(Error::InvalidKey));
    assert_eq!(
        verify(b"m", &hybrid_sig, &hybrid_sk),
        Err(Error::InvalidKey)
    );
    assert_eq!(sign(b"m", &kem_sk), Err(Error::InvalidKey));
    assert_eq!(sign(b"m", &hybrid_pk), Err(Error::InvalidKey));
    assert_eq!(seal(b"m", &hybrid_pk), Err(Error::InvalidKey));

    // Right kind, wrong length.
    assert_eq!(sign(b"m", &hybrid_sk[..69]), Err(Error::InvalidKey));
    assert_eq!(
        verify(b"m", &hybrid_sig, &hybrid_pk[..1989]),
        Err(Error::InvalidKey)
    );
}

#[test]
fn hybrid_public_keys_with_a_bad_ed25519_point_are_rejected() {
    let (pk, sk) = generate_signing_keypair().unwrap();
    let sig = sign(b"m", &sk).unwrap();

    // The identity and a point of order 8: forgeries can verify under such keys.
    let low_order = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    ];
    for point in low_order {
        let mut bad = pk.clone();
        bad[HDR..HDR + 32].copy_from_slice(&hex::decode(point).unwrap());
        assert_eq!(verify(b"m", &sig, &bad), Err(Error::InvalidKey), "{point}");
    }

    // An encoding that is not a point on the curve at all.
    let mut y = [0u8; 32];
    let off_curve = (2u8..=255)
        .find(|&candidate| {
            y[0] = candidate;
            EdVerifyingKey::from_bytes(&y).is_err()
        })
        .expect("some small y is not on the curve");
    y[0] = off_curve;
    let mut bad = pk.clone();
    bad[HDR..HDR + 32].copy_from_slice(&y);
    assert_eq!(verify(b"m", &sig, &bad), Err(Error::InvalidKey));
}

#[test]
fn tampered_and_malformed_hybrid_signatures_are_rejected() {
    let (pk, sk) = generate_signing_keypair().unwrap();
    let sig = sign(b"message", &sk).unwrap();

    // Every byte of the header and the Ed25519 half, and a spread of the ML-DSA half.
    let positions = (0..HDR + ED_SIG).chain((HDR + ED_SIG..sig.len()).step_by(23));
    for at in positions {
        let mut bad = sig.clone();
        bad[at] ^= 0x01;
        assert_eq!(verify(b"message", &bad, &pk), Ok(false), "flip at {at}");
    }

    assert_eq!(verify(b"message", &sig[..sig.len() - 1], &pk), Ok(false));
    let mut longer = sig.clone();
    longer.push(0);
    assert_eq!(verify(b"message", &longer, &pk), Ok(false));
    assert_eq!(verify(b"message", b"", &pk), Ok(false));
    assert_eq!(verify(b"message", b"PQCS\x01\x02", &pk), Ok(false));
}

#[test]
fn signing_is_hedged_and_keys_are_independent() {
    let (pk, sk) = generate_signing_keypair().unwrap();
    let (other_pk, _) = generate_signing_keypair().unwrap();
    let first = sign(b"m", &sk).unwrap();
    let second = sign(b"m", &sk).unwrap();

    // Ed25519 is deterministic, ML-DSA is hedged with fresh randomness.
    assert_eq!(first[..HDR + ED_SIG], second[..HDR + ED_SIG]);
    assert_ne!(first[HDR + ED_SIG..], second[HDR + ED_SIG..]);
    assert_eq!(verify(b"m", &first, &pk), Ok(true));
    assert_eq!(verify(b"m", &second, &pk), Ok(true));
    assert_eq!(verify(b"m", &first, &other_pk), Ok(false));
}
