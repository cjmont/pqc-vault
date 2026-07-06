# pqc-vault

> Hybrid post-quantum encryption and signatures for Rust — a libsodium-style API
> (`seal`/`open`, `sign`/`verify`) over the formally-verified
> [libcrux](https://github.com/cryspen/libcrux) backend. No primitive is
> hand-rolled.
>
> Cifrado y firmas post-cuánticas híbridas para Rust — una API estilo libsodium
> sobre el backend formalmente verificado libcrux. No se implementa ninguna
> primitiva a mano.

- **Encryption** (`seal`/`open`): **hybrid** X25519 (classical) + ML-KEM-768
  (post-quantum), combined via HKDF-SHA256 into AES-256-GCM. An attacker must
  break **both** to decrypt.
- **Signatures** (`sign`/`verify`): ML-DSA-65 (post-quantum).

## Install

```bash
cargo add pqc-vault
```

## Quickstart 🇬🇧

```rust
use pqc_vault::{generate_keypair, seal, open};

fn main() -> pqc_vault::Result<()> {
    // 1. The recipient holds a hybrid keypair (public to share, secret to keep).
    let (public_key, secret_key) = generate_keypair()?;

    // 2. Encrypt to the public key. `seal` works on bytes.
    let ciphertext = seal(b"customer IBAN: ES91...", &public_key)?;

    // 3. Only the secret key can decrypt.
    let plaintext = open(&ciphertext, &secret_key)?;
    assert_eq!(plaintext, b"customer IBAN: ES91...");
    Ok(())
}
```

### Signatures / Firmas

```rust
use pqc_vault::{generate_signing_keypair, sign, verify};

let (public_key, secret_key) = generate_signing_keypair()?;

let message = b"transfer 1000 EUR";
let signature = sign(message, &secret_key)?;

assert!(verify(message, &signature, &public_key)?);            // true
assert!(!verify(b"tampered", &signature, &public_key)?);       // false
# Ok::<(), pqc_vault::Error>(())
```

## Quickstart 🇪🇸

```rust
use pqc_vault::{generate_keypair, seal, open};

// 1. El destinatario tiene un par de claves híbrido.
let (clave_publica, clave_secreta) = generate_keypair()?;

// 2. Ciframos hacia la clave pública (trabaja con bytes).
let cifrado = seal(b"dato sensible", &clave_publica)?;

// 3. Solo la clave secreta descifra.
let claro = open(&cifrado, &clave_secreta)?;
assert_eq!(claro, b"dato sensible");
# Ok::<(), pqc_vault::Error>(())
```

## API

| Function | Description |
| --- | --- |
| `generate_keypair() -> Result<(Vec<u8>, Vec<u8>)>` | Hybrid encryption keypair `(public, secret)`. |
| `seal(data: &[u8], recipient_public: &[u8]) -> Result<Vec<u8>>` | Encrypt `data` to a recipient public key. |
| `open(sealed: &[u8], recipient_secret: &[u8]) -> Result<Vec<u8>>` | Decrypt with the recipient secret key. |
| `generate_signing_keypair() -> Result<(Vec<u8>, Vec<u8>)>` | ML-DSA-65 signing keypair `(public, secret)`. |
| `sign(message: &[u8], secret: &[u8]) -> Result<Vec<u8>>` | Sign a message. |
| `verify(message: &[u8], signature: &[u8], public: &[u8]) -> Result<bool>` | Verify a signature. |

Keys, ciphertexts and signatures are self-describing versioned byte blobs — passing
the wrong key type or a tampered ciphertext fails cleanly (a single generic error,
no padding/decryption oracle).

## What it uses

- **ML-KEM-768** (FIPS 203) via `libcrux-ml-kem` — formally verified (hax/F\*).
- **ML-DSA-65** (FIPS 204) via `libcrux-ml-dsa` — formally verified.
- **X25519** (`x25519-dalek`), **AES-256-GCM** (`aes-gcm`), **HKDF-SHA256**
  (`hkdf` + `sha2`). Randomness from the OS CSPRNG (`getrandom`).

The pinned backend is validated byte-for-byte against the official NIST ACVP
vectors for ML-KEM-768 and ML-DSA-65.

> This crate is the Rust core; a Node.js package with the same name is published
> on npm. It implements standard algorithms via a verified backend but is not a
> FIPS 140-3 validated module.

## License

[Apache-2.0](https://github.com/cjmont/pqc-vault/blob/main/LICENSE)
