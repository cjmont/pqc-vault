//! `open` on arbitrary and on damaged sealed messages, and with damaged secret keys.
//!
//! Nothing may panic, and nothing but the three messages this key really received may open.

#![no_main]

mod common;

use common::{blob, FIXTURE};
use libfuzzer_sys::fuzz_target;
use pqc_vault::{open, open_with_aad};

fuzz_target!(|data: &[u8]| {
    let f = &*FIXTURE;

    // The input as a sealed message, opened with the right key.
    let sealed = blob(data, &[&f.sealed_v2, &f.sealed_v2_aad, &f.sealed_v1]);
    if let Ok(plain) = open(&sealed, &f.kem_secret) {
        assert!(
            sealed == f.sealed_v2 || sealed == f.sealed_v1,
            "a forged message opened"
        );
        assert_eq!(plain, f.message);
    }
    if let Ok(plain) = open_with_aad(&sealed, &f.kem_secret, &f.aad) {
        assert!(sealed == f.sealed_v2_aad, "a forged message opened");
        assert_eq!(plain, f.message);
    }

    // The input as a secret key. A damaged key may still be an equivalent key, but it can never
    // turn a message into a different plaintext.
    let secret = blob(data, &[&f.kem_secret]);
    for sealed in [&f.sealed_v2, &f.sealed_v1] {
        if let Ok(plain) = open(sealed, &secret) {
            assert_eq!(plain, f.message);
        }
    }
});
