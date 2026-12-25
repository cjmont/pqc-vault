---
key: rust-tutorial
slug: post-quantum-encryption-rust
headline: Post-quantum encryption in Rust: a step-by-step tutorial
title: Post-quantum encryption in Rust: a step-by-step tutorial
description: Encrypt and sign data in Rust with post-quantum cryptography: add the pqc-vault crate, seal a record with X25519 and ML-KEM-768, and sign with ML-DSA-65.
tagline: From cargo add to encrypted records and signed messages, with programs you can compile and run.
about: Rust (programming language) | https://en.wikipedia.org/wiki/Rust_%28programming_language%29
---

## What you will build {#goal}

A small Rust program that encrypts a record so that only the holder of a secret key can read it, refuses a record that was moved or modified, and signs a message. The encryption is hybrid post-quantum: X25519 and ML-KEM-768 agree on the key, and AES-256-GCM encrypts the data. You need Rust 1.89 or newer.

## Step 1: add the crate {#install}

```bash
cargo add pqc-vault
```

The crate and its dependencies are written in Rust, so the build needs no C compiler. Every function takes and returns bytes, and every failure is a `pqc_vault::Error`.

## Step 2: encrypt and decrypt {#encrypt}

`generate_keypair` returns the public key first and the secret key second. `seal` encrypts to the public key and `open` decrypts with the secret key.

```rust
fn main() -> Result<(), pqc_vault::Error> {
    // Public key first, secret key second.
    let (public_key, secret_key) = pqc_vault::generate_keypair()?;
    println!("{} {}", public_key.len(), secret_key.len()); // 1222 2438

    let record = br#"{"name":"Ada Lovelace","iban":"ES9121000418450200051332"}"#;

    let sealed = pqc_vault::seal(record, &public_key)?;
    println!("{}", sealed.len() - record.len()); // 1155

    let opened = pqc_vault::open(&sealed, &secret_key)?;
    assert_eq!(opened, record);
    Ok(())
}
```

Give the public key to every service that writes data. Keep the secret key only where data is read, in a secret manager or a key management service, and never in the repository.

## Step 3: bind a record to its place {#aad}

The associated data says where a record belongs: the tenant, the table, the row. It is not stored in the result, but the record only opens with the same value. A record copied to another row is refused.

```rust
fn main() -> Result<(), pqc_vault::Error> {
    let (public_key, secret_key) = pqc_vault::generate_keypair()?;

    let sealed = pqc_vault::seal_with_aad(b"balance 1250.00", &public_key, b"accounts/7")?;

    // The same place opens the record.
    let opened = pqc_vault::open_with_aad(&sealed, &secret_key, b"accounts/7")?;
    assert_eq!(opened, b"balance 1250.00");

    // The record was copied to another account: it is refused.
    let moved = pqc_vault::open_with_aad(&sealed, &secret_key, b"accounts/8");
    assert!(matches!(moved, Err(pqc_vault::Error::DecryptionFailed)));
    Ok(())
}
```

## Step 4: sign and verify {#sign}

Signatures use a separate key pair. They are hybrid as well: Ed25519 and ML-DSA-65, and both must verify. The context separates the uses of one key, so a signature made for one purpose is not accepted for another.

```rust
fn main() -> Result<(), pqc_vault::Error> {
    let (public_key, secret_key) = pqc_vault::generate_signing_keypair()?;
    let message = br#"{"event":"payout.approved","id":"po_3301"}"#;

    let signature = pqc_vault::sign_with_context(message, &secret_key, b"webhook")?;
    println!("{}", signature.len()); // 3379

    // `verify_with_context` answers true or false.
    let valid = pqc_vault::verify_with_context(message, &signature, &public_key, b"webhook")?;
    assert!(valid);

    // `ensure_valid_with_context` returns an error instead, so `?` stops on a bad signature.
    pqc_vault::ensure_valid_with_context(message, &signature, &public_key, b"webhook")?;
    Ok(())
}
```

Use `ensure_valid` when a bad signature must stop the function. A boolean that nobody checks is the usual way a verification is skipped.

## Step 5: handle errors {#errors}

`open` reports the same error for a wrong key, a modified message and different associated data, so an attacker learns nothing from the difference. The `Error` enum is non-exhaustive, so a `match` needs a wildcard arm.

```rust
use pqc_vault::Error;

fn read(sealed: &[u8], secret_key: &[u8]) -> Option<Vec<u8>> {
    match pqc_vault::open(sealed, secret_key) {
        Ok(data) => Some(data),
        // Wrong key, modified message or different associated data.
        Err(Error::DecryptionFailed) => None,
        // The bytes are not a sealed message, or not a key.
        Err(Error::InvalidCiphertext | Error::InvalidKey) => None,
        // `Error` is non-exhaustive: keep a wildcard arm for future variants.
        Err(other) => {
            eprintln!("pqc-vault: {other}");
            None
        }
    }
}

fn main() -> Result<(), Error> {
    let (public_key, secret_key) = pqc_vault::generate_keypair()?;
    let (_, other_secret) = pqc_vault::generate_keypair()?;
    let sealed = pqc_vault::seal(b"secret", &public_key)?;

    assert!(read(&sealed, &secret_key).is_some());
    assert!(read(&sealed, &other_secret).is_none());
    assert!(read(b"not a sealed message", &secret_key).is_none());
    Ok(())
}
```

Error messages never contain key material or decrypted data, so they are safe to log.

## The same format in Node.js {#interop}

The npm package `pqc-vault` is built on this crate, and both write the same bytes. A record sealed by a Rust service opens in Node.js with the same secret key, and a signature made in Node.js verifies in Rust.

Keys are the same bytes in both languages too, so one key pair can serve a Rust service and a Node.js service. The [Node.js tutorial]({{page:node-tutorial}}) follows the same steps.

## Before production {#production}

- **Separate the keys.** Services that only write data need the public key. Only the service that reads holds the secret key.
- **Name your keys.** Store a key identifier next to each sealed record, so that keys can be rotated.
- **Bind records to their place.** Use the associated data for the tenant, the table and the row.
- **Mind the sizes.** A sealed record is 1155 bytes longer than the data, and a signature is 3379 bytes.
- **Protect your copies.** The library erases its own copies of secret material. The key bytes you receive are yours to protect.

## Frequently asked questions {#faq}

### Is there a Rust crate for post-quantum encryption?

Yes. Crates such as `libcrux-ml-kem` and `ml-kem` implement the ML-KEM primitive. pqc-vault builds a complete hybrid construction on top of the primitives: key agreement, key derivation, authenticated encryption, a message format and input validation.

### Which Rust version do I need?

Rust 1.89 or newer. The crate and its dependencies are written in Rust and need no C compiler.

### Does pqc-vault implement the algorithms itself?

No. ML-KEM-768 and ML-DSA-65 come from libcrux, X25519 and Ed25519 from the dalek crates, and AES-256-GCM and HKDF-SHA256 from RustCrypto. pqc-vault adds the hybrid construction, the format and the key validation.

### Can Rust and Node.js read each other's data?

Yes. The crate and the npm package write the same format, and keys are the same bytes in both. A test in the repository checks that messages from earlier versions still open.

### Is the data safe against quantum computers?

The key is agreed with X25519 and ML-KEM-768 together, and no quantum attack is known against ML-KEM-768. An attacker has to break both to read the data.

## Sources {#sources}

- [pqc-vault documentation]({{page:index}}): the full API, sizes and error list
- [pqc-vault on crates.io](https://crates.io/crates/pqc-vault)
- [API reference on docs.rs](https://docs.rs/pqc-vault)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- NIST, [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
