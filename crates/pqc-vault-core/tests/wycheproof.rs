//! Project Wycheproof test vectors for every primitive pqc-vault is built from.
//!
//! Wycheproof collects the inputs that have broken real implementations: low-order and
//! non-canonical curve points, malleable signatures, unreduced ML-KEM keys, ML-DSA signatures at
//! the edge of every bound. Like the ACVP vectors, most of them exercise the backend directly,
//! because the public API draws its own randomness and frames what it signs. Where a vector is a
//! key the library must refuse, it is also wrapped in a pqc-vault key blob and given to the
//! public API.
//!
//! Vendored from C2SP/wycheproof by scripts/vendor-wycheproof.mjs; the commit and the SHA-256 of
//! every file are in tests/vectors/wycheproof/manifest.json.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::{Signature, VerifyingKey};
use hkdf::Hkdf;
use libcrux_ml_dsa::ml_dsa_65;
use libcrux_ml_kem::mlkem768;
use pqc_vault::{generate_keypair, public_key_from_secret, seal, Error};
use serde_json::Value;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

const HDR: usize = 6; // "PQCK" | version | key type
const X25519_LEN: usize = 32;
const MLKEM_EK: usize = 1184;
const MLKEM_DK: usize = 2400;
const MLKEM_CT: usize = 1088;

fn load(json: &str) -> Vec<Value> {
    serde_json::from_str(json).expect("vector json array")
}

fn hx(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().unwrap_or("")).expect("valid hex")
}

fn has(v: &Value, flag: &str) -> bool {
    v["flags"]
        .as_array()
        .is_some_and(|flags| flags.iter().any(|f| f == flag))
}

fn result(v: &Value) -> &str {
    v["result"].as_str().expect("result")
}

fn tests(group: &Value) -> &Vec<Value> {
    group["tests"].as_array().expect("tests")
}

/// The vendored files must match the SHA-256 recorded in the manifest, so an edited vector can
/// never make a test pass.
#[test]
fn vendored_vectors_match_manifest() {
    let manifest: Value =
        serde_json::from_str(include_str!("vectors/wycheproof/manifest.json")).unwrap();
    let files: &[(&str, &str)] = &[
        (
            "x25519.json",
            include_str!("vectors/wycheproof/x25519.json"),
        ),
        (
            "ed25519.json",
            include_str!("vectors/wycheproof/ed25519.json"),
        ),
        (
            "aes-256-gcm.json",
            include_str!("vectors/wycheproof/aes-256-gcm.json"),
        ),
        (
            "hkdf-sha256.json",
            include_str!("vectors/wycheproof/hkdf-sha256.json"),
        ),
        (
            "ml-kem-768-decaps.json",
            include_str!("vectors/wycheproof/ml-kem-768-decaps.json"),
        ),
        (
            "ml-kem-768-encaps.json",
            include_str!("vectors/wycheproof/ml-kem-768-encaps.json"),
        ),
        (
            "ml-kem-768-decaps-validation.json",
            include_str!("vectors/wycheproof/ml-kem-768-decaps-validation.json"),
        ),
        (
            "ml-dsa-65-verify.json",
            include_str!("vectors/wycheproof/ml-dsa-65-verify.json"),
        ),
        (
            "ml-dsa-65-sign.json",
            include_str!("vectors/wycheproof/ml-dsa-65-sign.json"),
        ),
    ];
    assert_eq!(
        files.len(),
        manifest["files"].as_object().unwrap().len(),
        "a vendored file is not checked here"
    );
    for (name, content) in files {
        let got = hex::encode(Sha256::digest(content.as_bytes()));
        let want = manifest["files"][name]["sha256"].as_str().unwrap();
        assert_eq!(&got, want, "manifest sha256 mismatch for {name}");
    }
}

// ---------------- X25519 ----------------

/// Every vector gives the shared secret RFC 7748 defines, including for points on the twist,
/// non-canonical encodings and low-order points. The all-zero result is flagged as not
/// contributory exactly when Wycheproof says the shared secret is zero. Then the same point is
/// offered to `seal` as a recipient key: the library must refuse the low-order and the
/// non-canonical ones and accept the rest.
#[test]
fn x25519() {
    let v = load(include_str!("vectors/wycheproof/x25519.json"));
    let (recipient, _) = generate_keypair().unwrap();
    let (mut zero, mut refused) = (0, 0);
    for t in &v {
        let id = &t["id"];
        let private: [u8; 32] = hx(t, "private").try_into().unwrap();
        let public: [u8; 32] = hx(t, "public").try_into().unwrap();

        let shared = StaticSecret::from(private).diffie_hellman(&PublicKey::from(public));
        assert_eq!(shared.as_bytes()[..], hx(t, "shared")[..], "tcId {id}");
        let is_zero = has(t, "ZeroSharedSecret");
        assert_eq!(shared.was_contributory(), !is_zero, "tcId {id}");
        zero += usize::from(is_zero);

        let mut blob = recipient.clone();
        blob[HDR..HDR + X25519_LEN].copy_from_slice(&public);
        let must_refuse = has(t, "LowOrderPublic") || has(t, "NonCanonicalPublic");
        match seal(b"x", &blob) {
            Ok(_) => assert!(!must_refuse, "tcId {id}: sealed to a key it must refuse"),
            Err(Error::InvalidKey) => {
                assert!(must_refuse, "tcId {id}: refused an ordinary key");
                refused += 1;
            }
            Err(other) => panic!("tcId {id}: {other:?}"),
        }
    }
    assert_eq!(v.len(), 518);
    assert_eq!(zero, 31);
    println!(
        "Wycheproof X25519: {}/{} passing ({zero} zero shared secrets detected, \
         {refused} keys refused by seal)",
        v.len(),
        v.len()
    );
}

// ---------------- Ed25519 ----------------

/// `verify_strict`, the check the hybrid signature uses, accepts every valid vector and rejects
/// every invalid one: wrong lengths, non-canonical S (malleability), invalid encodings.
/// Wycheproof marks signatures under small-order and mixed-order public keys as "acceptable":
/// the strict check refuses every small-order key.
#[test]
fn ed25519() {
    let groups = load(include_str!("vectors/wycheproof/ed25519.json"));
    let (mut total, mut acceptable, mut acceptable_accepted) = (0, 0, 0);
    for group in &groups {
        let public = hx(group, "pk");
        for t in tests(group) {
            let id = &t["id"];
            let accepted = (|| {
                let key = VerifyingKey::from_bytes(&public[..].try_into().ok()?).ok()?;
                let signature = Signature::from_slice(&hx(t, "sig")).ok()?;
                key.verify_strict(&hx(t, "msg"), &signature).ok()
            })()
            .is_some();
            match result(t) {
                "valid" => assert!(accepted, "tcId {id}: valid signature rejected"),
                "invalid" => assert!(!accepted, "tcId {id}: invalid signature accepted"),
                "acceptable" => {
                    acceptable += 1;
                    acceptable_accepted += usize::from(accepted);
                    if has(t, "SmallOrderPublicKey") {
                        assert!(!accepted, "tcId {id}: small-order public key accepted");
                    }
                }
                other => panic!("tcId {id}: unknown result {other}"),
            }
            total += 1;
        }
    }
    assert_eq!(total, 210);
    println!(
        "Wycheproof Ed25519: {total}/{total} passing ({acceptable} left to the implementation, \
         {acceptable_accepted} of them accepted)"
    );
}

// ---------------- AES-256-GCM ----------------

/// 256-bit key, 96-bit nonce, 128-bit tag: the one parameter set the library uses.
#[test]
fn aes_256_gcm() {
    let v = load(include_str!("vectors/wycheproof/aes-256-gcm.json"));
    for t in &v {
        let id = &t["id"];
        let cipher = Aes256Gcm::new_from_slice(&hx(t, "key")).unwrap();
        let iv: [u8; 12] = hx(t, "iv").try_into().unwrap();
        let (msg, aad) = (hx(t, "msg"), hx(t, "aad"));
        let mut sealed = hx(t, "ct");
        sealed.extend_from_slice(&hx(t, "tag"));

        let opened = cipher.decrypt(
            &Nonce::from(iv),
            Payload {
                msg: &sealed,
                aad: &aad,
            },
        );
        match result(t) {
            "valid" => {
                assert_eq!(opened.as_deref(), Ok(&msg[..]), "tcId {id}");
                let made = cipher
                    .encrypt(
                        &Nonce::from(iv),
                        Payload {
                            msg: &msg,
                            aad: &aad,
                        },
                    )
                    .unwrap();
                assert_eq!(made, sealed, "tcId {id}");
            }
            "invalid" => assert!(opened.is_err(), "tcId {id}: modified tag accepted"),
            other => panic!("tcId {id}: unknown result {other}"),
        }
    }
    assert_eq!(v.len(), 66);
    println!("Wycheproof AES-256-GCM: {}/{} passing", v.len(), v.len());
}

// ---------------- HKDF-SHA256 ----------------

#[test]
fn hkdf_sha256() {
    let v = load(include_str!("vectors/wycheproof/hkdf-sha256.json"));
    for t in &v {
        let id = &t["id"];
        let size = t["size"].as_u64().unwrap() as usize;
        let mut okm = vec![0u8; size];
        let expanded = Hkdf::<Sha256>::new(Some(&hx(t, "salt")), &hx(t, "ikm"))
            .expand(&hx(t, "info"), &mut okm);
        match result(t) {
            "valid" => {
                assert!(expanded.is_ok(), "tcId {id}");
                assert_eq!(okm, hx(t, "okm"), "tcId {id}");
            }
            "invalid" => assert!(expanded.is_err(), "tcId {id}: oversized output produced"),
            other => panic!("tcId {id}: unknown result {other}"),
        }
    }
    assert_eq!(v.len(), 86);
    println!("Wycheproof HKDF-SHA256: {}/{} passing", v.len(), v.len());
}

// ---------------- ML-KEM-768 ----------------

/// Key generation from a seed and decapsulation, including implicit rejection: a modified
/// ciphertext must give the pseudorandom key the vector records, never an error and never the
/// real key. Seeds and ciphertexts of the wrong length cannot be turned into the fixed-size types
/// the backend takes.
#[test]
fn ml_kem_768_decapsulate() {
    let v = load(include_str!("vectors/wycheproof/ml-kem-768-decaps.json"));
    let (mut computed, mut wrong_length) = (0, 0);
    for t in &v {
        let id = &t["id"];
        let seed: Result<[u8; 64], _> = hx(t, "seed").try_into();
        let ciphertext: Result<[u8; MLKEM_CT], _> = hx(t, "c").try_into();
        let (Ok(seed), Ok(ciphertext)) = (seed, ciphertext) else {
            assert_eq!(result(t), "invalid", "tcId {id}");
            wrong_length += 1;
            continue;
        };
        assert_eq!(result(t), "valid", "tcId {id}");
        let pair = mlkem768::generate_key_pair(seed);
        assert_eq!(pair.pk().as_slice()[..], hx(t, "ek")[..], "tcId {id}");
        let key = mlkem768::decapsulate(
            pair.private_key(),
            &mlkem768::MlKem768Ciphertext::from(ciphertext),
        );
        assert_eq!(key[..], hx(t, "K")[..], "tcId {id}");
        computed += 1;
    }
    assert_eq!(v.len(), 201);
    assert_eq!((computed, wrong_length), (161, 40));
    println!(
        "Wycheproof ML-KEM-768 decapsulate: {}/{} passing ({wrong_length} wrong lengths refused)",
        v.len(),
        v.len()
    );
}

/// Encapsulation, and the encapsulation-key check of FIPS 203 section 7.2. Every key Wycheproof
/// marks invalid (a coefficient not reduced modulo q, a wrong length) is also put into a
/// pqc-vault public key blob: `seal` must refuse it.
#[test]
fn ml_kem_768_encapsulate() {
    let v = load(include_str!("vectors/wycheproof/ml-kem-768-encaps.json"));
    let (recipient, _) = generate_keypair().unwrap();
    let (mut valid, mut unreduced, mut wrong_length) = (0, 0, 0);
    for t in &v {
        let id = &t["id"];
        let ek = hx(t, "ek");

        // The blob the library would be handed: its own header and X25519 key, this ML-KEM key.
        let mut blob = recipient[..HDR + X25519_LEN].to_vec();
        blob.extend_from_slice(&ek);
        let sealed = seal(b"x", &blob);

        let Ok(ek) = <[u8; MLKEM_EK]>::try_from(&ek[..]) else {
            assert_eq!(result(t), "invalid", "tcId {id}");
            assert_eq!(sealed, Err(Error::InvalidKey), "tcId {id}");
            wrong_length += 1;
            continue;
        };
        let ek = mlkem768::MlKem768PublicKey::from(ek);
        match result(t) {
            "valid" => {
                assert!(mlkem768::validate_public_key(&ek), "tcId {id}");
                let m: [u8; 32] = hx(t, "m").try_into().unwrap();
                let (ciphertext, key) = mlkem768::encapsulate(&ek, m);
                assert_eq!(ciphertext.as_slice()[..], hx(t, "c")[..], "tcId {id}");
                assert_eq!(key[..], hx(t, "K")[..], "tcId {id}");
                assert!(sealed.is_ok(), "tcId {id}: seal refused a valid key");
                valid += 1;
            }
            "invalid" => {
                assert!(!mlkem768::validate_public_key(&ek), "tcId {id}");
                assert_eq!(sealed, Err(Error::InvalidKey), "tcId {id}");
                unreduced += 1;
            }
            other => panic!("tcId {id}: unknown result {other}"),
        }
    }
    assert_eq!(v.len(), 265);
    assert_eq!((valid, unreduced, wrong_length), (133, 112, 20));
    println!(
        "Wycheproof ML-KEM-768 encapsulate: {}/{} passing ({unreduced} unreduced keys and \
         {wrong_length} wrong lengths refused, by the backend and by seal)",
        v.len(),
        v.len()
    );
}

/// The decapsulation-key check of FIPS 203 section 7.3. Every decapsulation key is also put into
/// a pqc-vault secret key blob and decoded by the library: an invalid one must be refused, a
/// valid one must give back the encapsulation key it contains.
#[test]
fn ml_kem_768_decapsulation_key_check() {
    let v = load(include_str!(
        "vectors/wycheproof/ml-kem-768-decaps-validation.json"
    ));
    let (_, secret) = generate_keypair().unwrap();
    for t in &v {
        let id = &t["id"];
        let (dk, ciphertext) = (hx(t, "dk"), hx(t, "c"));

        let mut blob = secret[..HDR + X25519_LEN].to_vec();
        blob.extend_from_slice(&dk);
        let decoded = public_key_from_secret(&blob);

        let dk_fixed = <[u8; MLKEM_DK]>::try_from(&dk[..]);
        let ciphertext_fixed = <[u8; MLKEM_CT]>::try_from(&ciphertext[..]);
        if dk_fixed.is_err() {
            assert_eq!(result(t), "invalid", "tcId {id}");
            assert_eq!(decoded, Err(Error::InvalidKey), "tcId {id}");
            continue;
        }
        let dk = mlkem768::MlKem768PrivateKey::from(dk_fixed.unwrap());
        let Ok(ciphertext) = ciphertext_fixed else {
            assert_eq!(result(t), "invalid", "tcId {id}");
            continue;
        };
        let ciphertext = mlkem768::MlKem768Ciphertext::from(ciphertext);
        match result(t) {
            "valid" => {
                assert!(
                    mlkem768::validate_private_key(&dk, &ciphertext),
                    "tcId {id}"
                );
                let key = mlkem768::decapsulate(&dk, &ciphertext);
                assert_eq!(key[..], hx(t, "K")[..], "tcId {id}");
                let public = decoded.expect("valid key");
                assert_eq!(public[HDR + X25519_LEN..], hx(t, "ek")[..], "tcId {id}");
            }
            "invalid" => {
                assert!(
                    !mlkem768::validate_private_key(&dk, &ciphertext),
                    "tcId {id}"
                );
                assert_eq!(decoded, Err(Error::InvalidKey), "tcId {id}");
            }
            other => panic!("tcId {id}: unknown result {other}"),
        }
    }
    assert_eq!(v.len(), 9);
    println!(
        "Wycheproof ML-KEM-768 decapsulation key check: {}/{} passing",
        v.len(),
        v.len()
    );
}

// ---------------- ML-DSA-65 ----------------

/// Verification: modified signatures, hints that are not canonically encoded, values outside
/// the infinity-norm bound, contexts above 255 bytes, wrong lengths, and valid signatures at the
/// boundary of each bound.
#[test]
fn ml_dsa_65_verify() {
    let groups = load(include_str!("vectors/wycheproof/ml-dsa-65-verify.json"));
    let (mut total, mut rejected) = (0, 0);
    for group in &groups {
        let public = hx(group, "pk");
        for t in tests(group) {
            let id = &t["id"];
            let accepted = (|| {
                let key = ml_dsa_65::MLDSA65VerificationKey::new(public[..].try_into().ok()?);
                let signature = ml_dsa_65::MLDSA65Signature::new(hx(t, "sig")[..].try_into().ok()?);
                ml_dsa_65::verify(&key, &hx(t, "msg"), &hx(t, "ctx"), &signature).ok()
            })()
            .is_some();
            match result(t) {
                "valid" => assert!(accepted, "tcId {id}: valid signature rejected"),
                "invalid" => {
                    assert!(!accepted, "tcId {id}: invalid signature accepted");
                    rejected += 1;
                }
                other => panic!("tcId {id}: unknown result {other}"),
            }
            total += 1;
        }
    }
    assert_eq!((total, rejected), (210, 131));
    println!(
        "Wycheproof ML-DSA-65 verify: {total}/{total} passing ({rejected} forgeries rejected)"
    );
}

/// Signing from a seed gives, byte for byte, the signature the vector records, including for
/// messages that take many rounds of the rejection loop. The vectors flagged "Internal" give the
/// message representative mu instead of a message; the backend has no entry point that takes it,
/// so they are counted and left out.
#[test]
fn ml_dsa_65_sign() {
    let groups = load(include_str!("vectors/wycheproof/ml-dsa-65-sign.json"));
    let (mut total, mut signed, mut refused, mut external_mu) = (0, 0, 0, 0);
    for group in &groups {
        let seed: Result<[u8; 32], _> = hx(group, "seed").try_into();
        let pair = seed.ok().map(ml_dsa_65::generate_key_pair);
        if let Some(pair) = &pair {
            assert_eq!(
                pair.verification_key.as_ref()[..],
                hx(group, "pk")[..],
                "public key of the group with tcId {}",
                tests(group)[0]["id"]
            );
        }
        for t in tests(group) {
            let id = &t["id"];
            total += 1;
            if has(t, "Internal") {
                assert!(t["msg"].is_null(), "tcId {id}");
                external_mu += 1;
                continue;
            }
            let Some(pair) = &pair else {
                // A seed of the wrong length: there is no key to sign with.
                assert_eq!(result(t), "invalid", "tcId {id}");
                refused += 1;
                continue;
            };
            let randomness: [u8; 32] = if t["rnd"].is_null() {
                [0u8; 32]
            } else {
                hx(t, "rnd").try_into().unwrap()
            };
            let made = ml_dsa_65::sign(&pair.signing_key, &hx(t, "msg"), &hx(t, "ctx"), randomness);
            match result(t) {
                "valid" => {
                    assert_eq!(
                        made.expect("sign").as_ref()[..],
                        hx(t, "sig")[..],
                        "tcId {id}"
                    );
                    signed += 1;
                }
                "invalid" => {
                    assert!(made.is_err(), "tcId {id}: signed with an invalid input");
                    refused += 1;
                }
                other => panic!("tcId {id}: unknown result {other}"),
            }
        }
    }
    assert_eq!(total, 105);
    assert_eq!((signed, refused, external_mu), (84, 4, 17));
    println!(
        "Wycheproof ML-DSA-65 sign: {}/{} passing ({external_mu} more need the external-mu \
         interface and are not run)",
        signed + refused,
        signed + refused
    );
}
