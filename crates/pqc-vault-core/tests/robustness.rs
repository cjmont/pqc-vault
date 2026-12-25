//! Hostile and malformed input. Whatever bytes arrive, every entry point must return an error or
//! `false`: never panic, never open, never verify.
//!
//! The generator is a fixed-seed xorshift, so a failure reproduces exactly.

use pqc_vault::{
    generate_keypair, generate_signing_keypair, generate_signing_keypair_ml_dsa, open,
    open_with_aad, public_key_from_secret, seal, seal_v1, seal_with_aad, sign, sign_with_context,
    verify, verify_with_context,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
    /// A length that is often tiny, sometimes exactly one of the real blob sizes, sometimes large.
    fn length(&mut self) -> usize {
        const INTERESTING: [usize; 12] = [0, 1, 5, 6, 7, 70, 1155, 1222, 1990, 2438, 3315, 3379];
        match self.below(4) {
            0 => INTERESTING[self.below(INTERESTING.len())],
            1 => self.below(16),
            _ => self.below(4200),
        }
    }
}

/// Change `blob` in a random way that is guaranteed to differ from the original.
fn mutate(rng: &mut Rng, blob: &[u8]) -> Vec<u8> {
    let mut out = blob.to_vec();
    match rng.below(5) {
        0 => {
            for _ in 0..=rng.below(8) {
                let at = rng.below(out.len());
                out[at] ^= 1 + rng.below(255) as u8;
            }
            if out == blob {
                out[0] ^= 1;
            }
        }
        1 => out.truncate(rng.below(out.len())),
        2 => {
            let extra = 1 + rng.below(64);
            out.extend(rng.bytes(extra));
        }
        3 => {
            let at = rng.below(out.len());
            let len = 1 + rng.below(out.len() - at);
            out.drain(at..at + len);
        }
        _ => {
            let at = rng.below(out.len());
            out[at..].fill(0);
            if out == blob {
                out[at] ^= 0xff;
            }
        }
    }
    out
}

#[test]
fn arbitrary_bytes_never_panic_and_never_succeed() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let (kem_pk, kem_sk) = generate_keypair().unwrap();
    let (sign_pk, sign_sk) = generate_signing_keypair().unwrap();
    let (legacy_pk, _legacy_sk) = generate_signing_keypair_ml_dsa().unwrap();
    let sealed = seal(b"data", &kem_pk).unwrap();
    let signature = sign(b"data", &sign_sk).unwrap();

    for _ in 0..3000 {
        let len = rng.length();
        let junk = rng.bytes(len);
        let short_len = rng.below(300);
        let short = rng.bytes(short_len);

        // Junk where a message or a signature is expected.
        assert!(open(&junk, &kem_sk).is_err());
        assert!(open_with_aad(&junk, &kem_sk, &short).is_err());
        assert_ne!(verify(b"data", &junk, &sign_pk), Ok(true));
        assert_ne!(verify(b"data", &junk, &legacy_pk), Ok(true));
        assert_ne!(
            verify_with_context(b"data", &junk, &sign_pk, &short),
            Ok(true)
        );

        // Junk where a key is expected.
        assert!(seal(b"data", &junk).is_err());
        assert!(seal_v1(b"data", &junk).is_err());
        assert!(seal_with_aad(b"data", &junk, &short).is_err());
        assert!(open(&sealed, &junk).is_err());
        assert!(sign(b"data", &junk).is_err());
        assert!(sign_with_context(b"data", &junk, &short).is_err());
        assert!(verify(b"data", &signature, &junk).is_err());
        assert!(public_key_from_secret(&junk).is_err());

        // Every argument junk at once.
        let _ = open_with_aad(&junk, &short, &junk);
        let _ = verify_with_context(&junk, &short, &junk, &short);
    }
}

#[test]
fn well_formed_headers_over_random_material_are_handled() {
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let (kem_pk, kem_sk) = generate_keypair().unwrap();
    let (sign_pk, sign_sk) = generate_signing_keypair().unwrap();
    let sealed = seal(b"data", &kem_pk).unwrap();
    let signature = sign(b"data", &sign_sk).unwrap();

    for _ in 0..400 {
        // A correctly framed sealed message with random contents never opens.
        for suite in [1u8, 2] {
            let mut fake = b"PQCV".to_vec();
            fake.extend_from_slice(&[1, suite, 0]);
            let body = 1148 + rng.below(200);
            fake.extend(rng.bytes(body));
            assert!(open(&fake, &kem_sk).is_err());
        }

        // Correctly framed keys of every type with random material.
        for (key_type, len) in [
            (1u8, 1216),
            (2, 2432),
            (3, 1952),
            (4, 4032),
            (5, 1984),
            (6, 64),
        ] {
            let mut key = b"PQCK".to_vec();
            key.extend_from_slice(&[1, key_type]);
            key.extend(rng.bytes(len));

            // Nothing sealed for a real key opens under a random secret key, and no real
            // signature verifies under a random public key.
            assert!(open(&sealed, &key).is_err());
            assert_ne!(verify(b"data", &signature, &key), Ok(true));
            // The remaining calls only have to return.
            let _ = seal(b"data", &key);
            let _ = public_key_from_secret(&key);
            if let Ok(sig) = sign(b"data", &key) {
                // Random seeds are a valid signing key by construction, but not *this* key.
                assert_ne!(verify(b"data", &sig, &sign_pk), Ok(true));
            }
        }

        // A correctly framed signature with random contents never verifies.
        for (suite, len) in [(1u8, 3309), (2, 3373)] {
            let mut fake = b"PQCS".to_vec();
            fake.extend_from_slice(&[1, suite]);
            fake.extend(rng.bytes(len));
            assert_eq!(verify(b"data", &fake, &sign_pk), Ok(false));
        }
    }
}

#[test]
fn mutated_messages_and_signatures_are_always_rejected() {
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    let (kem_pk, kem_sk) = generate_keypair().unwrap();
    let (sign_pk, sign_sk) = generate_signing_keypair().unwrap();
    let (legacy_pk, legacy_sk) = generate_signing_keypair_ml_dsa().unwrap();

    let message = rng.bytes(300);
    let sealed_v2 = seal_with_aad(&message, &kem_pk, b"aad").unwrap();
    let sealed_v1 = seal_v1(&message, &kem_pk).unwrap();
    let hybrid_sig = sign_with_context(&message, &sign_sk, b"ctx").unwrap();
    let legacy_sig = sign(&message, &legacy_sk).unwrap();

    for _ in 0..1500 {
        assert!(open_with_aad(&mutate(&mut rng, &sealed_v2), &kem_sk, b"aad").is_err());
        assert!(open(&mutate(&mut rng, &sealed_v1), &kem_sk).is_err());
        assert_ne!(
            verify_with_context(&message, &mutate(&mut rng, &hybrid_sig), &sign_pk, b"ctx"),
            Ok(true)
        );
        assert_ne!(
            verify(&message, &mutate(&mut rng, &legacy_sig), &legacy_pk),
            Ok(true)
        );
        // The signed message itself, mutated.
        assert_ne!(
            verify_with_context(&mutate(&mut rng, &message), &hybrid_sig, &sign_pk, b"ctx"),
            Ok(true)
        );
    }

    // Mutated keys. A damaged public key never verifies. A damaged secret key either fails or,
    // when the damage only touched bits that play no part in decryption (see
    // `hardening.rs`), still returns the right plaintext: it never returns a wrong one.
    for _ in 0..300 {
        if let Ok(plaintext) = open_with_aad(&sealed_v2, &mutate(&mut rng, &kem_sk), b"aad") {
            assert_eq!(plaintext, message);
        }
        assert_ne!(
            verify_with_context(&message, &hybrid_sig, &mutate(&mut rng, &sign_pk), b"ctx"),
            Ok(true)
        );
        assert_ne!(
            verify(&message, &legacy_sig, &mutate(&mut rng, &legacy_pk)),
            Ok(true)
        );
    }
}
