//! Cross-version compatibility: key blobs, sealed messages and signatures produced by the previously
//! published release (pqc-vault 0.1.4, libcrux 0.0.9) must keep working with this build, and what this
//! build produces must stay valid under the same keys. Deployed peers upgrade at different times
//! (a server before its mobile apps), so the wire formats cannot drift between releases.
//!
//! `vectors/interop-0.1.4.json` holds test-only keys generated with 0.1.4. Never use them elsewhere.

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
