//! Arbitrary and damaged bytes as keys, for every function that takes one.
//!
//! Nothing may panic or hang. A key the library accepts must work: what is sealed to an
//! accepted public key has the documented size, and what an accepted hybrid signing key signs
//! verifies under the public key derived from it.

#![no_main]

mod common;

use common::{blob, FIXTURE};
use libfuzzer_sys::fuzz_target;
use pqc_vault::{public_key_from_secret, seal, seal_with_aad, sign, sign_with_context, verify};

const SEALED_OVERHEAD: usize = 1155;

fuzz_target!(|data: &[u8]| {
    let f = &*FIXTURE;

    // A recipient public key.
    let public = blob(data, &[&f.kem_public, &f.hybrid_sign_public]);
    if let Ok(sealed) = seal(&f.message, &public) {
        assert_eq!(sealed.len(), f.message.len() + SEALED_OVERHEAD);
    }
    let _ = seal_with_aad(&f.message, &public, &f.aad);

    // A secret key of any kind.
    let secret = blob(
        data,
        &[&f.kem_secret, &f.hybrid_sign_secret, &f.ml_dsa_sign_secret],
    );
    let derived = public_key_from_secret(&secret);
    if let Ok(signature) = sign(&f.message, &secret) {
        if let Ok(public) = &derived {
            assert_eq!(verify(&f.message, &signature, public), Ok(true));
        }
    }
    let _ = sign_with_context(&f.message, &secret, &f.context);
});
