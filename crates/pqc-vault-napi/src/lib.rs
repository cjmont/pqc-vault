//! Node.js binding for pqc-vault via napi-rs.
//!
//! Every operation runs on the libuv thread pool (`AsyncTask`) so the JS event
//! loop is never blocked, and each function returns a real `Promise`. Inputs
//! accept any `Uint8Array` (Node `Buffer` included) and are copied before the
//! call returns, so later changes to the caller's buffer cannot race with the
//! worker thread.
//!
//! Three properties this layer adds on top of the core:
//!
//! * **No secret buffer outlives its task.** The copies of secret keys and of
//!   plaintext that a task holds are wiped when the task is dropped.
//! * **A panic never takes the process down.** Each computation runs inside
//!   `catch_unwind`; a panic in this crate or in a dependency rejects the
//!   promise with the generic `internal error` instead of aborting Node.
//! * **Errors are generic.** They surface with the core's fixed messages (no
//!   secret material, no decryption oracle). The JavaScript wrapper maps each
//!   message to a stable `code`.

use std::panic::{catch_unwind, AssertUnwindSafe};

use napi::bindgen_prelude::*;
use napi::{Env, Task};
use napi_derive::napi;
use zeroize::Zeroizing;

/// Message of the error a caught panic is reported as. Same text as the core's
/// `Error::Internal`.
const INTERNAL: &str = "internal error";

/// Run a core operation, turning both its errors and any panic into a
/// `napi::Error` with a generic message.
fn guarded<T>(operation: impl FnOnce() -> pqc_vault::Result<T>) -> Result<T> {
    match catch_unwind(AssertUnwindSafe(operation)) {
        // Core error messages are intentionally generic (no secrets, no oracle).
        Ok(result) => result.map_err(|e| Error::from_reason(e.to_string())),
        Err(_) => Err(Error::from_reason(INTERNAL)),
    }
}

/// Bytes that are secret or sensitive: wiped when dropped.
type Secret = Zeroizing<Vec<u8>>;

fn secret(bytes: &Uint8Array) -> Secret {
    Zeroizing::new(bytes.to_vec())
}

fn optional(bytes: Option<Uint8Array>) -> Vec<u8> {
    bytes.map(|b| b.to_vec()).unwrap_or_default()
}

/// A keypair returned to JS as `{ publicKey, secretKey }`.
#[napi(object)]
pub struct KeyPair {
    pub public_key: Buffer,
    pub secret_key: Buffer,
}

fn key_pair(output: (Vec<u8>, Vec<u8>)) -> KeyPair {
    KeyPair {
        public_key: output.0.into(),
        secret_key: output.1.into(),
    }
}

pub struct GenerateKeypairTask;
impl Task for GenerateKeypairTask {
    type Output = (Vec<u8>, Vec<u8>);
    type JsValue = KeyPair;

    fn compute(&mut self) -> Result<Self::Output> {
        guarded(pqc_vault::generate_keypair)
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(key_pair(output))
    }
}

pub struct GenerateSigningKeypairTask {
    ml_dsa_only: bool,
}
impl Task for GenerateSigningKeypairTask {
    type Output = (Vec<u8>, Vec<u8>);
    type JsValue = KeyPair;

    fn compute(&mut self) -> Result<Self::Output> {
        if self.ml_dsa_only {
            guarded(pqc_vault::generate_signing_keypair_ml_dsa)
        } else {
            guarded(pqc_vault::generate_signing_keypair)
        }
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(key_pair(output))
    }
}

pub struct SealTask {
    data: Secret,
    recipient_public_key: Vec<u8>,
    aad: Vec<u8>,
    legacy_v1: bool,
}
impl Task for SealTask {
    type Output = Vec<u8>;
    type JsValue = Buffer;

    fn compute(&mut self) -> Result<Self::Output> {
        guarded(|| {
            if self.legacy_v1 {
                pqc_vault::seal_v1(&self.data, &self.recipient_public_key)
            } else {
                pqc_vault::seal_with_aad(&self.data, &self.recipient_public_key, &self.aad)
            }
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output.into())
    }
}

pub struct OpenTask {
    ciphertext: Vec<u8>,
    recipient_secret_key: Secret,
    aad: Vec<u8>,
}
impl Task for OpenTask {
    type Output = Vec<u8>;
    type JsValue = Buffer;

    fn compute(&mut self) -> Result<Self::Output> {
        guarded(|| {
            pqc_vault::open_with_aad(&self.ciphertext, &self.recipient_secret_key, &self.aad)
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output.into())
    }
}

pub struct SignTask {
    message: Vec<u8>,
    secret_key: Secret,
    context: Vec<u8>,
}
impl Task for SignTask {
    type Output = Vec<u8>;
    type JsValue = Buffer;

    fn compute(&mut self) -> Result<Self::Output> {
        guarded(|| pqc_vault::sign_with_context(&self.message, &self.secret_key, &self.context))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output.into())
    }
}

pub struct VerifyTask {
    message: Vec<u8>,
    signature: Vec<u8>,
    public_key: Vec<u8>,
    context: Vec<u8>,
}
impl Task for VerifyTask {
    type Output = bool;
    type JsValue = bool;

    fn compute(&mut self) -> Result<Self::Output> {
        guarded(|| {
            pqc_vault::verify_with_context(
                &self.message,
                &self.signature,
                &self.public_key,
                &self.context,
            )
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct PublicKeyFromSecretTask {
    secret_key: Secret,
}
impl Task for PublicKeyFromSecretTask {
    type Output = Vec<u8>;
    type JsValue = Buffer;

    fn compute(&mut self) -> Result<Self::Output> {
        guarded(|| pqc_vault::public_key_from_secret(&self.secret_key))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output.into())
    }
}

/// Generate a hybrid (X25519 + ML-KEM-768) encryption keypair.
#[napi(ts_return_type = "Promise<{ publicKey: Buffer, secretKey: Buffer }>")]
pub fn generate_keypair() -> AsyncTask<GenerateKeypairTask> {
    AsyncTask::new(GenerateKeypairTask)
}

/// Generate a signing keypair: hybrid Ed25519 + ML-DSA-65, or ML-DSA-65 only
/// (the 0.1.x keys) when `mlDsaOnly` is true.
#[napi(ts_return_type = "Promise<{ publicKey: Buffer, secretKey: Buffer }>")]
pub fn generate_signing_keypair(ml_dsa_only: bool) -> AsyncTask<GenerateSigningKeypairTask> {
    AsyncTask::new(GenerateSigningKeypairTask { ml_dsa_only })
}

/// Hybrid-encrypt `data` to a recipient public key. `aad` is authenticated but
/// not stored. `legacyV1` writes the 0.1.x format, which carries no `aad`.
#[napi(ts_return_type = "Promise<Buffer>")]
pub fn seal(
    data: Uint8Array,
    recipient_public_key: Uint8Array,
    aad: Option<Uint8Array>,
    legacy_v1: bool,
) -> AsyncTask<SealTask> {
    AsyncTask::new(SealTask {
        data: secret(&data),
        recipient_public_key: recipient_public_key.to_vec(),
        aad: optional(aad),
        legacy_v1,
    })
}

/// Decrypt a sealed message with the recipient secret key. Returns plaintext.
#[napi(ts_return_type = "Promise<Buffer>")]
pub fn open(
    ciphertext: Uint8Array,
    recipient_secret_key: Uint8Array,
    aad: Option<Uint8Array>,
) -> AsyncTask<OpenTask> {
    AsyncTask::new(OpenTask {
        ciphertext: ciphertext.to_vec(),
        recipient_secret_key: secret(&recipient_secret_key),
        aad: optional(aad),
    })
}

/// Sign a message with a signing secret key. Returns the signature.
#[napi(ts_return_type = "Promise<Buffer>")]
pub fn sign(
    message: Uint8Array,
    secret_key: Uint8Array,
    context: Option<Uint8Array>,
) -> AsyncTask<SignTask> {
    AsyncTask::new(SignTask {
        message: message.to_vec(),
        secret_key: secret(&secret_key),
        context: optional(context),
    })
}

/// Verify a signature over a message against a signing public key.
#[napi(ts_return_type = "Promise<boolean>")]
pub fn verify(
    message: Uint8Array,
    signature: Uint8Array,
    public_key: Uint8Array,
    context: Option<Uint8Array>,
) -> AsyncTask<VerifyTask> {
    AsyncTask::new(VerifyTask {
        message: message.to_vec(),
        signature: signature.to_vec(),
        public_key: public_key.to_vec(),
        context: optional(context),
    })
}

/// Recompute the public key that belongs to a secret key.
#[napi(ts_return_type = "Promise<Buffer>")]
pub fn public_key_from_secret(secret_key: Uint8Array) -> AsyncTask<PublicKeyFromSecretTask> {
    AsyncTask::new(PublicKeyFromSecretTask {
        secret_key: secret(&secret_key),
    })
}

/// Test hook, compiled only with the `test-hooks` feature and never part of a
/// published build: panics on the worker thread, to prove that a panic rejects
/// the promise instead of aborting the process.
#[cfg(feature = "test-hooks")]
pub struct PanicTask;

#[cfg(feature = "test-hooks")]
impl Task for PanicTask {
    type Output = ();
    type JsValue = ();

    fn compute(&mut self) -> Result<Self::Output> {
        guarded(|| -> pqc_vault::Result<()> { panic!("deliberate panic from the test hook") })
    }

    fn resolve(&mut self, _env: Env, _output: Self::Output) -> Result<Self::JsValue> {
        Ok(())
    }
}

#[cfg(feature = "test-hooks")]
#[napi(js_name = "__testPanic", ts_return_type = "Promise<void>")]
pub fn test_panic() -> AsyncTask<PanicTask> {
    AsyncTask::new(PanicTask)
}
