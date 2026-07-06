# pqc-vault

> Hybrid post-quantum encryption and signatures for Rust — a libsodium-style API
> (`seal`/`open`, `sign`/`verify`) over the formally-verified
> [libcrux](https://github.com/cryspen/libcrux) backend. No primitive is
> hand-rolled. Built for fintech that must protect data **today** against
> **harvest-now, decrypt-later**.
>
> Cifrado y firmas post-cuánticas híbridas para Rust — API estilo libsodium sobre
> el backend formalmente verificado libcrux. Pensada para fintech que debe
> proteger datos **hoy** frente al ataque **harvest-now, decrypt-later**.

- **Encryption** (`seal`/`open`): **hybrid** X25519 (classical) + ML-KEM-768
  (post-quantum) → HKDF-SHA256 → AES-256-GCM. An attacker must break **both**.
- **Signatures** (`sign`/`verify`): ML-DSA-65 (post-quantum).

## Install

```bash
cargo add pqc-vault
```

## API

| Function | Description |
| --- | --- |
| `generate_keypair() -> Result<(Vec<u8>, Vec<u8>)>` | Hybrid **encryption** keypair `(public, secret)`. |
| `seal(data: &[u8], recipient_public: &[u8]) -> Result<Vec<u8>>` | Encrypt `data` to a recipient public key. |
| `open(sealed: &[u8], recipient_secret: &[u8]) -> Result<Vec<u8>>` | Decrypt with the recipient secret key. |
| `generate_signing_keypair() -> Result<(Vec<u8>, Vec<u8>)>` | ML-DSA-65 **signing** keypair `(public, secret)`. |
| `sign(message: &[u8], secret: &[u8]) -> Result<Vec<u8>>` | Sign a message. |
| `verify(message: &[u8], signature: &[u8], public: &[u8]) -> Result<bool>` | Verify a signature (`Ok(false)` if invalid). |

All inputs/outputs are bytes. Keys, ciphertexts and signatures are self-describing
versioned blobs — the wrong key type or a tampered ciphertext fails cleanly with a
single generic error (no padding/decryption oracle). Encryption and signature use
**separate** keypairs.

---

# 🏦 Fintech recipes / Recetas fintech

### 1. Protect customer PII at rest (GDPR) · Proteger PII de clientes en reposo

🇬🇧 Encrypt each record before storing it. Keep only the **public** key on your app
servers; the **secret** key lives in a hardened service (HSM/KMS). Even if the
database leaks, the rows are unreadable — and still safe once quantum computers arrive.

🇪🇸 Cifra cada registro antes de guardarlo. En los servidores de app tienes solo la
clave **pública**; la **secreta** vive en un servicio endurecido (HSM/KMS). Aunque se
filtre la base de datos, las filas son ilegibles — y siguen a salvo con la cuántica.

```rust
use pqc_vault::{generate_keypair, seal, open};

// One-time setup: the vault service generates a long-lived keypair.
let (vault_public, vault_secret) = generate_keypair()?;

// App server (only has vault_public): encrypt before writing to the DB.
let record = br#"{"customer_id":"c_842","iban":"ES9121000418450200051332"}"#;
let ciphertext = seal(record, &vault_public)?;
// store `ciphertext` (a Vec<u8>) in your BYTEA / BLOB column

// Vault service (holds vault_secret): read it back when authorized.
let plaintext = open(&ciphertext, &vault_secret)?;
assert_eq!(plaintext, record);```

### 2. Send data to a partner / another service · Enviar datos a un tercero

🇬🇧 The recipient shares only their **public** key. You seal to it; only they can
open it with their secret key. Great for sharing KYC data or statements between
services without exposing it in transit.

🇪🇸 El destinatario comparte solo su clave **pública**. Tú sellas hacia ella; solo él
abre con su secreta. Ideal para compartir KYC o extractos entre servicios sin
exponerlos en tránsito.

```rust
use pqc_vault::{generate_keypair, seal};

// The PARTNER generates their keypair and gives you ONLY the public key.
let (partner_public, _partner_secret) = generate_keypair()?;

// You: seal the payload to the partner's public key and send the bytes.
let payload = br#"{"kyc":"passport:123","score":740}"#;
let package = seal(payload, &partner_public)?;
// transmit `package`; only the partner can open() it with _partner_secret```

### 3. Sign a payment order (authenticity + non-repudiation) · Firmar una orden de pago

🇬🇧 A signature proves **who** issued the order and that it **wasn't modified** — it
does **not** hide it. The executing service verifies the signature before moving money.

🇪🇸 La firma prueba **quién** emitió la orden y que **no se modificó** — no la oculta.
El servicio que ejecuta verifica la firma antes de mover dinero.

```rust
use pqc_vault::{generate_signing_keypair, sign, verify};

let (signer_public, signer_secret) = generate_signing_keypair()?;

let order = br#"{"from":"acct_1","to_iban":"DE89370400440532013000","eur":1000}"#;
let signature = sign(order, &signer_secret)?;

// Downstream: only execute if the signature is valid for this exact order.
assert!(verify(order, &signature, &signer_public)?);
let tampered = br#"{"from":"acct_1","to_iban":"DE89370400440532013000","eur":9999}"#;
assert!(!verify(tampered, &signature, &signer_public)?); // false — rejected```

### 4. Sign **and** encrypt (the combined fintech flow) · Firmar y cifrar a la vez

🇬🇧 Typical case: **sign** the order (authenticity) and **encrypt** the customer data
(confidentiality). Two separate keypairs.

🇪🇸 Caso típico: **firmar** la orden (autenticidad) y **cifrar** los datos del cliente
(confidencialidad). Dos pares de claves distintos.

```rust
use pqc_vault::{generate_keypair, generate_signing_keypair, seal, open, sign, verify};

let (enc_pub, enc_sec) = generate_keypair()?;          // for encryption
let (sig_pub, sig_sec) = generate_signing_keypair()?;  // for signing

let order = br#"{"ref":"tx_99","amount_eur":1000}"#;
let pii   = br#"{"name":"Ada","iban":"ES91..."}"#;

let signature  = sign(order, &sig_sec)?;   // order travels in clear, but signed
let ciphertext = seal(pii, &enc_pub)?;     // PII travels encrypted

// Receiver: verify the order, then decrypt the PII.
assert!(verify(order, &signature, &sig_pub)?);
let pii_back = open(&ciphertext, &enc_sec)?;
assert_eq!(pii_back, pii);```

### 5. Tamper detection · Detección de manipulación

🇬🇧 Any change to the ciphertext (or a wrong key) fails — a single generic error, no
oracle. 🇪🇸 Cualquier cambio del ciphertext (o clave equivocada) falla — error genérico,
sin oráculo.

```rust
use pqc_vault::{generate_keypair, seal, open};

let (pk, sk) = generate_keypair()?;
let mut ct = seal(b"balance: 42000 EUR", &pk)?;
let last = ct.len() - 1;
ct[last] ^= 0x01;                      // flip one bit of the GCM tag
assert!(open(&ct, &sk).is_err());     // rejected```

---

# 🏭 More industries / Más industrias

The same two operations (encrypt and sign) fit many regulated sectors.
Las mismas dos operaciones (cifrar y firmar) encajan en muchos sectores regulados.

### Healthcare · Salud (HIPAA)

🇬🇧 A clinic encrypts a medical record at rest, so a database leak exposes nothing.
🇪🇸 Una clínica cifra un historial médico en reposo, así una filtración de la base de
datos no expone nada.

```rust
use pqc_vault::{generate_keypair, seal, open};

let (clinic_public, clinic_secret) = generate_keypair()?;
let record = br#"{"patient":"Carlos Montano","dx":"E11.9","hba1c":7.1}"#;
let stored = seal(record, &clinic_public)?;
assert_eq!(open(&stored, &clinic_secret)?, record);
```

### Legal e-signature · Firma electrónica legal

🇬🇧 A party signs a contract. Later anyone can prove Carlos Montano signed this exact
text and that it was not modified.
🇪🇸 Una parte firma un contrato. Después cualquiera puede probar que Carlos Montano
firmó ese texto exacto y que no se modificó.

```rust
use pqc_vault::{generate_signing_keypair, sign, verify};

let (signer_public, signer_secret) = generate_signing_keypair()?;
let contract = br#"{"doc":"NDA","party":"Carlos Montano","date":"2026-07-06"}"#;
let signature = sign(contract, &signer_secret)?;
assert!(verify(contract, &signature, &signer_public)?);
```

### Government / eID · Gobierno / identidad digital

🇬🇧 An authority stamps a credential with its signing key. A verifier checks it
offline with the authority public key.
🇪🇸 Una autoridad sella una credencial con su clave de firma. Un verificador la
comprueba sin conexión con la clave pública de la autoridad.

```rust
use pqc_vault::{generate_signing_keypair, sign, verify};

let (authority_public, authority_secret) = generate_signing_keypair()?;
let credential = br#"{"id":"ES-99887766","holder":"Carlos Montano"}"#;
let stamp = sign(credential, &authority_secret)?;
assert!(verify(credential, &stamp, &authority_public)?);
```

### Supply chain / IoT firmware · Cadena de suministro / firmware IoT

🇬🇧 A vendor signs a firmware image. The device installs it only if the signature
checks out, blocking tampered or fake updates.
🇪🇸 Un proveedor firma una imagen de firmware. El dispositivo la instala solo si la
firma es válida, bloqueando actualizaciones manipuladas o falsas.

```rust
use pqc_vault::{generate_signing_keypair, sign, verify};

let (vendor_public, vendor_secret) = generate_signing_keypair()?;
let firmware = b"fw 2.3.1 sha256:9af3c1 released by Carlos Montano";
let signature = sign(firmware, &vendor_secret)?;
assert!(verify(firmware, &signature, &vendor_public)?);
```

### Secure messaging · Mensajería segura

🇬🇧 A sender encrypts a message to the recipient public key. Only the recipient reads it.
🇪🇸 Un emisor cifra un mensaje hacia la clave pública del destinatario. Solo el
destinatario lo lee.

```rust
use pqc_vault::{generate_keypair, seal, open};

let (recipient_public, recipient_secret) = generate_keypair()?;
let message = b"Carlos Montano: the audit passed, ship it.";
let envelope = seal(message, &recipient_public)?;
assert_eq!(open(&envelope, &recipient_secret)?, message);
```

## Key management (read this) · Gestión de claves (léelo)

🇬🇧 pqc-vault does **not** store keys for you. The **secret key is the crown jewel**:
keep it in an HSM/KMS or a hardened service, never in the same place as the
ciphertext, never in logs. Randomness comes from the OS CSPRNG (`getrandom`).

🇪🇸 pqc-vault **no** guarda claves por ti. La **clave secreta es lo crítico**: guárdala
en un HSM/KMS o servicio endurecido, nunca junto al ciphertext, nunca en logs. La
aleatoriedad viene del CSPRNG del sistema (`getrandom`).

## What it uses / Qué usa

- **ML-KEM-768** (FIPS 203) via `libcrux-ml-kem` — formally verified (hax/F\*).
- **ML-DSA-65** (FIPS 204) via `libcrux-ml-dsa` — formally verified.
- **X25519** (`x25519-dalek`), **AES-256-GCM** (`aes-gcm`), **HKDF-SHA256**
  (`hkdf` + `sha2`).

The pinned backend is validated byte-for-byte against the official NIST ACVP
vectors for ML-KEM-768 and ML-DSA-65.

> This is the Rust core; a Node.js package with the same name is published on npm.
> It implements standard algorithms via a verified backend but is **not** a FIPS
> 140-3 validated module.

## License

[Apache-2.0](https://github.com/cjmont/pqc-vault/blob/main/LICENSE)
