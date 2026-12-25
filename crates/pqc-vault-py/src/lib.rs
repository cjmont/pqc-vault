//! Python binding for pqc-vault via PyO3.
//!
//! This module is `pqc_vault._native`. The package `pqc_vault` wraps it with
//! keyword options, input checks and type hints; applications import that.
//!
//! What this layer adds on top of the core:
//!
//! * **The interpreter is released during every operation.** Other Python
//!   threads run while a key is generated or a message is sealed. Inputs are
//!   immutable `bytes`, borrowed without a copy.
//! * **A panic never becomes a `BaseException`.** Each computation runs inside
//!   `catch_unwind`; a panic in this crate or in a dependency is raised as
//!   `InternalError`, which `except Exception` handles, instead of PyO3's
//!   `PanicException`.
//! * **Errors are generic.** They carry the core's fixed messages (no secret
//!   material, no decryption oracle) and a stable `code`, the same string the
//!   Node.js package uses.
//! * **Secret outputs do not linger in Rust memory.** The buffer that held a
//!   secret key or a decrypted message is wiped once Python has its copy.

use std::panic::{catch_unwind, AssertUnwindSafe};

use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

create_exception!(
    pqc_vault,
    PqcVaultError,
    PyException,
    "Base class of every error pqc-vault raises. Catch it to handle them all; read `code` to tell them apart."
);
create_exception!(
    pqc_vault,
    InvalidKeyError,
    PqcVaultError,
    "Not a key of the expected kind, or key material that fails validation."
);
create_exception!(
    pqc_vault,
    InvalidCiphertextError,
    PqcVaultError,
    "Not a sealed message: bad magic, version, suite or length."
);
create_exception!(
    pqc_vault,
    DecryptionFailedError,
    PqcVaultError,
    "Wrong key, modified message, or associated data that does not match. The cause is deliberately not distinguished."
);
create_exception!(
    pqc_vault,
    MessageTooLargeError,
    PqcVaultError,
    "More data than one sealed message can carry."
);
create_exception!(
    pqc_vault,
    ContextTooLongError,
    PqcVaultError,
    "A signing context above 255 bytes."
);
create_exception!(
    pqc_vault,
    UnsupportedError,
    PqcVaultError,
    "The operation is not available for this key type."
);
create_exception!(
    pqc_vault,
    RandomnessUnavailableError,
    PqcVaultError,
    "The system random generator failed."
);
create_exception!(
    pqc_vault,
    InternalError,
    PqcVaultError,
    "An unexpected failure inside the library."
);

/// Message of the error a caught panic is reported as. Same text as the core's
/// `Error::Internal`.
const INTERNAL: &str = "internal error";

/// The Python exception for a core error. The messages are the core's fixed,
/// generic ones.
fn raise(error: pqc_vault::Error) -> PyErr {
    use pqc_vault::Error;

    let message = error.to_string();
    match error {
        Error::InvalidKey => InvalidKeyError::new_err(message),
        Error::InvalidCiphertext => InvalidCiphertextError::new_err(message),
        Error::DecryptionFailed => DecryptionFailedError::new_err(message),
        Error::MessageTooLarge => MessageTooLargeError::new_err(message),
        Error::ContextTooLong => ContextTooLongError::new_err(message),
        Error::Unsupported => UnsupportedError::new_err(message),
        Error::RandomnessUnavailable => RandomnessUnavailableError::new_err(message),
        // `Internal`, and anything a later core version adds: reported without
        // passing an unknown message through. `VerificationFailed` is never
        // returned by the functions called here (`verify` answers with a bool).
        _ => InternalError::new_err(INTERNAL),
    }
}

/// Run a core operation with the interpreter released, turning both its errors
/// and any panic into a `PqcVaultError`.
fn guarded<T: Send>(
    py: Python<'_>,
    operation: impl FnOnce() -> pqc_vault::Result<T> + Send,
) -> PyResult<T> {
    match py.detach(|| catch_unwind(AssertUnwindSafe(operation))) {
        Ok(result) => result.map_err(raise),
        Err(_) => Err(InternalError::new_err(INTERNAL)),
    }
}

type KeyPair<'py> = (Bound<'py, PyBytes>, Bound<'py, PyBytes>);

/// Hand a `(public, secret)` pair to Python and wipe the Rust copy of the secret.
fn key_pair(py: Python<'_>, output: (Vec<u8>, Vec<u8>)) -> KeyPair<'_> {
    let (public, secret) = output;
    let secret = Zeroizing::new(secret);
    (PyBytes::new(py, &public), PyBytes::new(py, &secret))
}

/// Generate a hybrid (X25519 + ML-KEM-768) encryption keypair: `(public, secret)`.
#[pyfunction]
fn generate_keypair(py: Python<'_>) -> PyResult<KeyPair<'_>> {
    let output = guarded(py, pqc_vault::generate_keypair)?;
    Ok(key_pair(py, output))
}

/// Generate a signing keypair: hybrid (Ed25519 + ML-DSA-65), or ML-DSA-65 alone
/// (the 0.1.x keys) when `ml_dsa_only` is true.
#[pyfunction]
fn generate_signing_keypair(py: Python<'_>, ml_dsa_only: bool) -> PyResult<KeyPair<'_>> {
    let output = if ml_dsa_only {
        guarded(py, pqc_vault::generate_signing_keypair_ml_dsa)?
    } else {
        guarded(py, pqc_vault::generate_signing_keypair)?
    };
    Ok(key_pair(py, output))
}

/// Hybrid-encrypt `data` to `public_key`. `legacy_v1` writes the 0.1.x format,
/// which cannot carry associated data.
#[pyfunction]
fn seal<'py>(
    py: Python<'py>,
    data: &[u8],
    public_key: &[u8],
    aad: Option<&[u8]>,
    legacy_v1: bool,
) -> PyResult<Bound<'py, PyBytes>> {
    let aad = aad.unwrap_or_default();
    let sealed = guarded(py, || {
        if legacy_v1 {
            pqc_vault::seal_v1(data, public_key)
        } else {
            pqc_vault::seal_with_aad(data, public_key, aad)
        }
    })?;
    Ok(PyBytes::new(py, &sealed))
}

/// Decrypt a sealed message with `secret_key`.
#[pyfunction]
fn open<'py>(
    py: Python<'py>,
    sealed: &[u8],
    secret_key: &[u8],
    aad: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let aad = aad.unwrap_or_default();
    let plain = Zeroizing::new(guarded(py, || {
        pqc_vault::open_with_aad(sealed, secret_key, aad)
    })?);
    Ok(PyBytes::new(py, &plain))
}

/// Sign `message` with a signing secret key, under `context` if given.
#[pyfunction]
fn sign<'py>(
    py: Python<'py>,
    message: &[u8],
    secret_key: &[u8],
    context: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let context = context.unwrap_or_default();
    let signature = guarded(py, || {
        pqc_vault::sign_with_context(message, secret_key, context)
    })?;
    Ok(PyBytes::new(py, &signature))
}

/// Whether `signature` is valid for `message` under `public_key` and `context`.
#[pyfunction]
fn verify(
    py: Python<'_>,
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
    context: Option<&[u8]>,
) -> PyResult<bool> {
    let context = context.unwrap_or_default();
    guarded(py, || {
        pqc_vault::verify_with_context(message, signature, public_key, context)
    })
}

/// Recompute the public key that belongs to a secret key.
#[pyfunction]
fn public_key_from_secret<'py>(
    py: Python<'py>,
    secret_key: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let public = guarded(py, || pqc_vault::public_key_from_secret(secret_key))?;
    Ok(PyBytes::new(py, &public))
}

/// Raises `InternalError` from a panic, to prove a panic is contained. Only in
/// builds with the `test-hooks` feature: published wheels do not have it.
#[cfg(feature = "test-hooks")]
#[pyfunction]
fn _panic_for_tests(py: Python<'_>) -> PyResult<()> {
    guarded(py, || -> pqc_vault::Result<()> {
        panic!("deliberate panic to test containment")
    })
}

/// Native part of pqc-vault. Import `pqc_vault` instead.
#[pymodule]
mod _native {
    use pyo3::prelude::*;

    #[pymodule_export]
    use super::{
        generate_keypair, generate_signing_keypair, open, public_key_from_secret, seal, sign,
        verify,
    };

    #[cfg(feature = "test-hooks")]
    #[pymodule_export]
    use super::_panic_for_tests;

    #[pymodule_export]
    use super::{
        ContextTooLongError, DecryptionFailedError, InternalError, InvalidCiphertextError,
        InvalidKeyError, MessageTooLargeError, PqcVaultError, RandomnessUnavailableError,
        UnsupportedError,
    };

    #[pymodule_init]
    fn init(module: &Bound<'_, PyModule>) -> PyResult<()> {
        module.add("__version__", env!("CARGO_PKG_VERSION"))?;

        // The stable code of each error, the same strings the Node.js package uses.
        let py = module.py();
        let code = |class: Bound<'_, pyo3::types::PyType>, code: &str| class.setattr("code", code);
        code(py.get_type::<InvalidKeyError>(), "ERR_PQC_INVALID_KEY")?;
        code(
            py.get_type::<InvalidCiphertextError>(),
            "ERR_PQC_INVALID_CIPHERTEXT",
        )?;
        code(
            py.get_type::<DecryptionFailedError>(),
            "ERR_PQC_DECRYPTION_FAILED",
        )?;
        code(
            py.get_type::<MessageTooLargeError>(),
            "ERR_PQC_MESSAGE_TOO_LARGE",
        )?;
        code(
            py.get_type::<ContextTooLongError>(),
            "ERR_PQC_CONTEXT_TOO_LONG",
        )?;
        code(py.get_type::<UnsupportedError>(), "ERR_PQC_UNSUPPORTED")?;
        code(
            py.get_type::<RandomnessUnavailableError>(),
            "ERR_PQC_RANDOMNESS_UNAVAILABLE",
        )?;
        code(py.get_type::<InternalError>(), "ERR_PQC_INTERNAL")?;
        Ok(())
    }
}
