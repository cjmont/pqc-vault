//! `verify` on arbitrary and on damaged signatures and public keys.
//!
//! Nothing may panic, and only the signature and the key that were really used may verify:
//! both schemes are strongly unforgeable, so no other encoding of a signature is valid.

#![no_main]

mod common;

use common::{blob, FIXTURE};
use libfuzzer_sys::fuzz_target;
use pqc_vault::{ensure_valid, verify, verify_with_context};

fuzz_target!(|data: &[u8]| {
    let f = &*FIXTURE;

    // The input as a signature.
    let signature = blob(
        data,
        &[
            &f.hybrid_signature,
            &f.hybrid_signature_context,
            &f.ml_dsa_signature,
        ],
    );
    if verify(&f.message, &signature, &f.hybrid_sign_public) == Ok(true) {
        assert!(
            signature == f.hybrid_signature,
            "a forged signature verified"
        );
    }
    if verify_with_context(&f.message, &signature, &f.hybrid_sign_public, &f.context) == Ok(true) {
        assert!(
            signature == f.hybrid_signature_context,
            "a forged signature verified"
        );
    }
    if verify(&f.message, &signature, &f.ml_dsa_sign_public) == Ok(true) {
        assert!(
            signature == f.ml_dsa_signature,
            "a forged signature verified"
        );
    }
    assert_eq!(
        ensure_valid(&f.message, &signature, &f.hybrid_sign_public).is_ok(),
        signature == f.hybrid_signature
    );

    // The input as a public key.
    let public = blob(data, &[&f.hybrid_sign_public, &f.ml_dsa_sign_public]);
    if verify(&f.message, &f.hybrid_signature, &public) == Ok(true) {
        assert!(public == f.hybrid_sign_public, "verified under another key");
    }
    if verify(&f.message, &f.ml_dsa_signature, &public) == Ok(true) {
        assert!(public == f.ml_dsa_sign_public, "verified under another key");
    }

    // The input as a message: a signature is valid for one message only.
    if verify(data, &f.hybrid_signature, &f.hybrid_sign_public) == Ok(true) {
        assert!(data == f.message, "verified for another message");
    }
});
