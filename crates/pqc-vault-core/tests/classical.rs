//! Known-answer tests for the classical half of the hybrid construction.
//!
//! The post-quantum primitives are pinned by the NIST ACVP vectors in `acvp.rs`. These pin the
//! classical ones against their RFC test vectors, so a dependency bump (x25519-dalek, hkdf, sha2)
//! that changed an output would fail here instead of silently breaking deployed peers.

use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

fn arr32(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str).unwrap().try_into().unwrap()
}

/// RFC 7748 section 6.1: X25519 Diffie-Hellman.
#[test]
fn x25519_rfc7748_section_6_1() {
    let alice_sk = arr32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let alice_pk = arr32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let bob_sk = arr32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let bob_pk = arr32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let shared = arr32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    let alice = StaticSecret::from(alice_sk);
    let bob = StaticSecret::from(bob_sk);

    assert_eq!(PublicKey::from(&alice).as_bytes(), &alice_pk);
    assert_eq!(PublicKey::from(&bob).as_bytes(), &bob_pk);
    assert_eq!(
        alice.diffie_hellman(&PublicKey::from(bob_pk)).as_bytes(),
        &shared
    );
    assert_eq!(
        bob.diffie_hellman(&PublicKey::from(alice_pk)).as_bytes(),
        &shared
    );
}

/// RFC 5869 appendix A.1: HKDF-SHA256, basic test case.
#[test]
fn hkdf_sha256_rfc5869_case_1() {
    let ikm = [0x0bu8; 22];
    let salt = hex::decode("000102030405060708090a0b0c").unwrap();
    let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
    let want = hex::decode(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    )
    .unwrap();

    let mut okm = [0u8; 42];
    Hkdf::<Sha256>::new(Some(&salt), &ikm)
        .expand(&info, &mut okm)
        .unwrap();
    assert_eq!(okm.as_slice(), want.as_slice());
}

/// AES-256-GCM, test cases 14 and 16 of the GCM specification (McGrew and Viega).
#[test]
fn aes_256_gcm_spec_test_cases() {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    // Test case 14: all-zero key and IV, one zero block.
    let out = Aes256Gcm::new_from_slice(&[0u8; 32])
        .unwrap()
        .encrypt(&Nonce::from([0u8; 12]), &[0u8; 16][..])
        .unwrap();
    assert_eq!(
        hex::encode(out),
        "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
    );

    // Test case 16: 60-byte plaintext with associated data.
    let key =
        hex::decode("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308").unwrap();
    let iv: [u8; 12] = hex::decode("cafebabefacedbaddecaf888")
        .unwrap()
        .try_into()
        .unwrap();
    let pt = hex::decode(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    )
    .unwrap();
    let aad = hex::decode("feedfacedeadbeeffeedfacedeadbeefabaddad2").unwrap();
    let want = "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
                8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662\
                76fc6ece0f4e1768cddf8853bb2d551b";

    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    let out = cipher
        .encrypt(
            &Nonce::from(iv),
            Payload {
                msg: &pt,
                aad: &aad,
            },
        )
        .unwrap();
    assert_eq!(hex::encode(&out), want);
    let back = cipher
        .decrypt(
            &Nonce::from(iv),
            Payload {
                msg: &out,
                aad: &aad,
            },
        )
        .unwrap();
    assert_eq!(back, pt);
}

/// RFC 8032 section 7.1, test 1 and test 2: Ed25519.
#[test]
fn ed25519_rfc8032_section_7_1() {
    use ed25519_dalek::{Signature, Signer, SigningKey};

    let cases = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
    ];
    for (seed, public, message, signature) in cases {
        let key = SigningKey::from_bytes(&arr32(seed));
        let message = hex::decode(message).unwrap();
        let want: [u8; 64] = hex::decode(signature).unwrap().try_into().unwrap();

        assert_eq!(key.verifying_key().as_bytes(), &arr32(public));
        assert_eq!(key.sign(&message).to_bytes(), want);
        assert!(key
            .verifying_key()
            .verify_strict(&message, &Signature::from_bytes(&want))
            .is_ok());
    }
}
