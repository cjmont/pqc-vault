//! Cross-version compatibility: key blobs, sealed messages and signatures produced by the previously
//! published release (pqc-vault 0.1.4, libcrux 0.0.9) must keep working with this build, and what this
//! build produces must stay valid under the same keys. Deployed peers upgrade at different times
//! (a server before its mobile apps), so the wire formats cannot drift between releases.
//!
//! `vectors/interop-0.1.4.json` and `vectors/interop-0.2.0.json` hold test-only keys generated with
//! those releases. Never use them elsewhere.

use serde_json::Value;

fn fixture() -> Value {
    serde_json::from_str(include_str!("vectors/interop-0.1.4.json")).unwrap()
}

fn hx(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap()).unwrap()
}

#[test]
fn opens_messages_sealed_by_the_previous_release() {
    let f = fixture();
    let plain = pqc_vault::open(&hx(&f, "sealed"), &hx(&f, "kem_secret")).unwrap();
    assert_eq!(plain, hx(&f, "message_hex"));
}

#[test]
fn seals_to_keys_generated_by_the_previous_release() {
    let f = fixture();
    let sealed = pqc_vault::seal(b"new build to old key", &hx(&f, "kem_public")).unwrap();
    assert_eq!(
        pqc_vault::open(&sealed, &hx(&f, "kem_secret")).unwrap(),
        b"new build to old key"
    );
    // A flipped bit anywhere still fails closed.
    let mut bad = sealed.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(pqc_vault::open(&bad, &hx(&f, "kem_secret")).is_err());
}

#[test]
fn verifies_signatures_made_by_the_previous_release() {
    let f = fixture();
    let msg = hx(&f, "message_hex");
    assert!(pqc_vault::verify(&msg, &hx(&f, "signature"), &hx(&f, "sign_public")).unwrap());
    assert!(!pqc_vault::verify(
        b"another message",
        &hx(&f, "signature"),
        &hx(&f, "sign_public")
    )
    .unwrap());
}

#[test]
fn signs_with_keys_generated_by_the_previous_release() {
    let f = fixture();
    let sig = pqc_vault::sign(b"new build, old signing key", &hx(&f, "sign_secret")).unwrap();
    assert!(
        pqc_vault::verify(b"new build, old signing key", &sig, &hx(&f, "sign_public")).unwrap()
    );
}

// ---- material generated with 0.2.0: suite 2, associated data, hybrid signatures ----

fn fixture_0_2() -> Value {
    serde_json::from_str(include_str!("vectors/interop-0.2.0.json")).unwrap()
}

#[test]
fn opens_every_kind_of_message_sealed_by_0_2_0() {
    let f = fixture_0_2();
    let (secret, message) = (hx(&f, "kem_secret"), hx(&f, "message_hex"));

    assert_eq!(
        pqc_vault::open(&hx(&f, "sealed_v2"), &secret).unwrap(),
        message
    );
    assert_eq!(
        pqc_vault::open(&hx(&f, "sealed_v1"), &secret).unwrap(),
        message
    );
    assert_eq!(
        pqc_vault::open_with_aad(&hx(&f, "sealed_v2_aad"), &secret, &hx(&f, "aad_hex")).unwrap(),
        message
    );
    assert!(pqc_vault::open(&hx(&f, "sealed_v2_aad"), &secret).is_err());
    assert_eq!(
        pqc_vault::public_key_from_secret(&secret).unwrap(),
        hx(&f, "kem_public")
    );
}

#[test]
fn verifies_every_kind_of_signature_made_by_0_2_0() {
    let f = fixture_0_2();
    let message = hx(&f, "message_hex");
    let (hybrid_public, context) = (hx(&f, "hybrid_sign_public"), hx(&f, "context_hex"));

    assert!(pqc_vault::verify(&message, &hx(&f, "hybrid_signature"), &hybrid_public).unwrap());
    assert!(pqc_vault::verify_with_context(
        &message,
        &hx(&f, "hybrid_signature_context"),
        &hybrid_public,
        &context
    )
    .unwrap());
    assert!(!pqc_vault::verify(
        &message,
        &hx(&f, "hybrid_signature_context"),
        &hybrid_public
    )
    .unwrap());
    assert!(pqc_vault::verify(
        &message,
        &hx(&f, "ml_dsa_signature"),
        &hx(&f, "ml_dsa_sign_public")
    )
    .unwrap());
    assert_eq!(
        pqc_vault::public_key_from_secret(&hx(&f, "hybrid_sign_secret")).unwrap(),
        hybrid_public
    );
}

#[test]
fn keys_generated_by_0_2_0_keep_sealing_and_signing() {
    let f = fixture_0_2();
    let sealed = pqc_vault::seal(b"later build", &hx(&f, "kem_public")).unwrap();
    assert_eq!(
        pqc_vault::open(&sealed, &hx(&f, "kem_secret")).unwrap(),
        b"later build"
    );
    for (secret, public) in [
        ("hybrid_sign_secret", "hybrid_sign_public"),
        ("ml_dsa_sign_secret", "ml_dsa_sign_public"),
    ] {
        let sig = pqc_vault::sign(b"later build", &hx(&f, secret)).unwrap();
        assert!(pqc_vault::verify(b"later build", &sig, &hx(&f, public)).unwrap());
    }
}
