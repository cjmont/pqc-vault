//! WebAssembly binding for pqc-vault via wasm-bindgen: what the `pqc-vault/web`
//! entry of the npm package runs in a browser.
//!
//! The JavaScript wrapper (`packages/pqc-vault/src/web.ts`) validates the
//! arguments and maps errors to codes exactly as the Node.js entry does; this
//! layer only moves bytes in and out of the core.
//!
//! Three properties this layer adds on top of the core:
//!
//! * **No secret is left behind in the WebAssembly memory.** Every argument
//!   arrives as an owned buffer inside the linear memory and every secret one
//!   (plaintext, secret keys) is wiped when the call ends. Results are copied
//!   to a JavaScript `Uint8Array` and the copy inside the linear memory is
//!   wiped as well. wasm-bindgen's own way of returning a `Vec<u8>` frees the
//!   buffer without wiping it, so no function here returns one. What the
//!   JavaScript engine does with its own copies is out of this library's
//!   reach.
//! * **A panic never leaves a half-used instance in service.** WebAssembly has
//!   no unwinding here: a panic stops the instance with a trap. The wrapper
//!   turns the trap into the generic `internal error` and starts a new
//!   instance for the next call.
//! * **Errors are generic.** They surface with the core's fixed messages (no
//!   secret material, no decryption oracle). The wrapper maps each message to
//!   a stable `code`.

use js_sys::{Array, Uint8Array};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

/// Bytes that are secret or sensitive: wiped when dropped.
type Secret = Zeroizing<Vec<u8>>;

/// The core's fixed, generic message as a JavaScript `Error`.
fn failure(error: pqc_vault::Error) -> JsError {
    JsError::new(&error.to_string())
}

/// A JavaScript `Uint8Array` holding a copy of `bytes`, outside the linear memory.
fn copy_out(bytes: &[u8]) -> Uint8Array {
    Uint8Array::from(bytes)
}

/// `[publicKey, secretKey]`. The secret key inside the linear memory is wiped
/// once it has been copied out.
fn key_pair(output: (Vec<u8>, Vec<u8>)) -> Array {
    let (public_key, secret_key) = output;
    let secret_key: Secret = Zeroizing::new(secret_key);
    Array::of2(&copy_out(&public_key), &copy_out(&secret_key))
}

/// Generate a hybrid (X25519 + ML-KEM-768) encryption keypair.
/// Returns `[publicKey, secretKey]`.
#[wasm_bindgen(js_name = generateKeypair)]
pub fn generate_keypair() -> Result<Array, JsError> {
    pqc_vault::generate_keypair().map(key_pair).map_err(failure)
}

/// Generate a signing keypair: hybrid Ed25519 + ML-DSA-65, or ML-DSA-65 only
/// (the 0.1.x keys) when `mlDsaOnly` is true. Returns `[publicKey, secretKey]`.
#[wasm_bindgen(js_name = generateSigningKeypair)]
pub fn generate_signing_keypair(ml_dsa_only: bool) -> Result<Array, JsError> {
    let generated = if ml_dsa_only {
        pqc_vault::generate_signing_keypair_ml_dsa()
    } else {
        pqc_vault::generate_signing_keypair()
    };
    generated.map(key_pair).map_err(failure)
}

/// Hybrid-encrypt `data` to a recipient public key. `aad` is authenticated but
/// not stored; empty means none. `legacyV1` writes the 0.1.x format, which
/// carries no `aad`.
#[wasm_bindgen]
pub fn seal(
    data: Vec<u8>,
    recipient_public_key: Vec<u8>,
    aad: Vec<u8>,
    legacy_v1: bool,
) -> Result<Uint8Array, JsError> {
    let data: Secret = Zeroizing::new(data);
    let sealed = if legacy_v1 {
        pqc_vault::seal_v1(&data, &recipient_public_key)
    } else {
        pqc_vault::seal_with_aad(&data, &recipient_public_key, &aad)
    };
    sealed.map(|bytes| copy_out(&bytes)).map_err(failure)
}

/// Decrypt a sealed message with the recipient secret key. Returns plaintext.
#[wasm_bindgen]
pub fn open(
    ciphertext: Vec<u8>,
    recipient_secret_key: Vec<u8>,
    aad: Vec<u8>,
) -> Result<Uint8Array, JsError> {
    let recipient_secret_key: Secret = Zeroizing::new(recipient_secret_key);
    let plaintext: Secret = pqc_vault::open_with_aad(&ciphertext, &recipient_secret_key, &aad)
        .map(Zeroizing::new)
        .map_err(failure)?;
    Ok(copy_out(&plaintext))
}

/// Sign a message with a signing secret key. Returns the signature.
#[wasm_bindgen]
pub fn sign(
    message: Vec<u8>,
    secret_key: Vec<u8>,
    context: Vec<u8>,
) -> Result<Uint8Array, JsError> {
    let secret_key: Secret = Zeroizing::new(secret_key);
    pqc_vault::sign_with_context(&message, &secret_key, &context)
        .map(|bytes| copy_out(&bytes))
        .map_err(failure)
}

/// Verify a signature over a message against a signing public key.
#[wasm_bindgen]
pub fn verify(
    message: Vec<u8>,
    signature: Vec<u8>,
    public_key: Vec<u8>,
    context: Vec<u8>,
) -> Result<bool, JsError> {
    pqc_vault::verify_with_context(&message, &signature, &public_key, &context).map_err(failure)
}

/// Recompute the public key that belongs to a secret key.
#[wasm_bindgen(js_name = publicKeyFromSecret)]
pub fn public_key_from_secret(secret_key: Vec<u8>) -> Result<Uint8Array, JsError> {
    let secret_key: Secret = Zeroizing::new(secret_key);
    pqc_vault::public_key_from_secret(&secret_key)
        .map(|bytes| copy_out(&bytes))
        .map_err(failure)
}

/// Test hook, compiled only with the `test-hooks` feature and never part of a
/// published build: panics, to prove that a panic rejects the promise and that
/// the next call runs on a fresh instance.
#[cfg(feature = "test-hooks")]
#[wasm_bindgen(js_name = __testPanic)]
pub fn test_panic() {
    panic!("deliberate panic from the test hook");
}
