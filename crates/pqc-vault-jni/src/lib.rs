//! Java binding for pqc-vault via JNI.
//!
//! This library is loaded by the Java class `io.github.cjmont.pqcvault.Native`.
//! The public Java API (`PqcVault`) wraps it with argument checks, typed
//! exceptions and key pair classes; applications use that.
//!
//! The JNI surface is deliberately small. Every function takes and returns
//! `byte[]` (plus one `int`), and none of them creates a Java object other
//! than a byte array, looks a class up or throws:
//!
//! * **Failures are reported as a status, not thrown from here.** A function
//!   that fails returns `null` and writes a status code into the one-element
//!   `status` array its caller passed. The Java side turns the code into the
//!   matching exception. A `null` with the status untouched means the JNI
//!   layer itself failed or a panic was caught: Java reports it as an internal
//!   error, unless the JVM already has an exception pending (an
//!   `OutOfMemoryError` for a result that does not fit), which is then thrown.
//! * **A panic never crosses into the JVM.** Each body runs inside
//!   `catch_unwind` (through `EnvUnowned::with_env`).
//! * **Errors are generic.** Only the core's error kind leaves this layer: no
//!   message built from input, no secret material, no decryption oracle.
//! * **Secrets do not linger in Rust memory.** Copies of secret keys and of
//!   plaintext made here are wiped before the function returns.
//! * **No critical sections.** Inputs are copied out of the Java heap, so a
//!   long operation never holds the garbage collector back.

use jni::errors::{ErrorPolicy, Result as JniResult};
use jni::objects::{JByteArray, JClass};
use jni::sys::jint;
use jni::{Env, EnvUnowned};
use zeroize::Zeroizing;

// Status codes. `Native.java` holds the same table; keep them in step.
const INVALID_KEY: i8 = 1;
const INVALID_CIPHERTEXT: i8 = 2;
const DECRYPTION_FAILED: i8 = 3;
const MESSAGE_TOO_LARGE: i8 = 4;
const CONTEXT_TOO_LONG: i8 = 5;
const UNSUPPORTED: i8 = 6;
const RANDOMNESS_UNAVAILABLE: i8 = 7;
const INTERNAL: i8 = 8;

/// The status code of a core error.
fn status_of(error: pqc_vault::Error) -> i8 {
    use pqc_vault::Error;

    match error {
        Error::InvalidKey => INVALID_KEY,
        Error::InvalidCiphertext => INVALID_CIPHERTEXT,
        Error::DecryptionFailed => DECRYPTION_FAILED,
        Error::MessageTooLarge => MESSAGE_TOO_LARGE,
        Error::ContextTooLong => CONTEXT_TOO_LONG,
        Error::Unsupported => UNSUPPORTED,
        Error::RandomnessUnavailable => RANDOMNESS_UNAVAILABLE,
        // `Internal`, and anything a later core version adds. `VerificationFailed`
        // is never returned by the functions called here (`verify` answers with a
        // bool).
        _ => INTERNAL,
    }
}

/// What a native method does when its body fails at the JNI level or panics:
/// return the default (`null`, or `0`) and nothing else. Nothing is logged and
/// nothing is thrown from here; an exception the JVM itself raised stays
/// pending and is thrown when the method returns.
struct NullOnFailure;

impl<T: Default, E> ErrorPolicy<T, E> for NullOnFailure {
    type Captures<'unowned_env_local: 'native_method, 'native_method> = ();

    fn on_error<'unowned_env_local: 'native_method, 'native_method>(
        _env: &mut Env<'unowned_env_local>,
        _captures: &mut Self::Captures<'unowned_env_local, 'native_method>,
        _error: E,
    ) -> JniResult<T> {
        Ok(T::default())
    }

    fn on_panic<'unowned_env_local: 'native_method, 'native_method>(
        _env: &mut Env<'unowned_env_local>,
        _captures: &mut Self::Captures<'unowned_env_local, 'native_method>,
        _payload: Box<dyn std::any::Any + Send + 'static>,
    ) -> JniResult<T> {
        Ok(T::default())
    }

    fn on_internal_jni_error<'unowned_env_local: 'native_method, 'native_method>(
        _captures: &mut Self::Captures<'unowned_env_local, 'native_method>,
        _error: jni::errors::Error,
    ) -> T {
        T::default()
    }

    fn on_internal_panic<'unowned_env_local: 'native_method, 'native_method>(
        _captures: &mut Self::Captures<'unowned_env_local, 'native_method>,
        _payload: Box<dyn std::any::Any + Send + 'static>,
    ) -> T {
        T::default()
    }
}

/// A copy of a Java byte array, wiped when dropped. Used for every input: the
/// cost is nothing next to the cryptography, and no caller has to remember
/// which arguments are secret.
fn read(env: &Env<'_>, array: &JByteArray<'_>) -> JniResult<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(env.convert_byte_array(array)?))
}

/// Report a failure: write `code` into `status` and return `null`.
fn fail<'local>(env: &Env<'_>, status: &JByteArray<'_>, code: i8) -> JniResult<JByteArray<'local>> {
    status.set_region(env, 0, &[code])?;
    Ok(JByteArray::default())
}

/// Hand the outcome of a core operation to Java: the bytes as a new array, or
/// `null` with the error's code in `status`.
fn reply<'local>(
    env: &mut Env<'local>,
    status: &JByteArray<'_>,
    outcome: pqc_vault::Result<Vec<u8>>,
) -> JniResult<JByteArray<'local>> {
    // Wiped on every path: the bytes may be a decrypted message.
    match outcome.map(Zeroizing::new) {
        // A Java array cannot be longer than `i32::MAX`.
        Ok(bytes) if bytes.len() > jint::MAX as usize => fail(env, status, MESSAGE_TOO_LARGE),
        Ok(bytes) => env.byte_array_from_slice(&bytes),
        Err(error) => fail(env, status, status_of(error)),
    }
}

/// A key pair as one array: the public key's length (4 bytes, big endian), the
/// public key, the secret key. The Java side splits it and wipes it.
fn reply_key_pair<'local>(
    env: &mut Env<'local>,
    status: &JByteArray<'_>,
    outcome: pqc_vault::Result<(Vec<u8>, Vec<u8>)>,
) -> JniResult<JByteArray<'local>> {
    let (public, secret) = match outcome {
        Ok((public, secret)) => (public, Zeroizing::new(secret)),
        Err(error) => return fail(env, status, status_of(error)),
    };
    let Ok(public_length) = u32::try_from(public.len()) else {
        return fail(env, status, INTERNAL);
    };
    let mut joined = Zeroizing::new(Vec::with_capacity(4 + public.len() + secret.len()));
    joined.extend_from_slice(&public_length.to_be_bytes());
    joined.extend_from_slice(&public);
    joined.extend_from_slice(&secret);
    env.byte_array_from_slice(&joined)
}

/// `static native byte[] generateKeypair(byte[] status)`
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_cjmont_pqcvault_Native_generateKeypair<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    status: JByteArray<'caller>,
) -> JByteArray<'caller> {
    unowned_env
        .with_env(|env| -> JniResult<_> {
            reply_key_pair(env, &status, pqc_vault::generate_keypair())
        })
        .resolve::<NullOnFailure>()
}

/// `static native byte[] generateSigningKeypair(int mlDsaOnly, byte[] status)`
///
/// Hybrid (Ed25519 + ML-DSA-65), or ML-DSA-65 alone (the 0.1.x keys) when
/// `mlDsaOnly` is not zero.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_cjmont_pqcvault_Native_generateSigningKeypair<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    ml_dsa_only: jint,
    status: JByteArray<'caller>,
) -> JByteArray<'caller> {
    unowned_env
        .with_env(|env| -> JniResult<_> {
            let outcome = if ml_dsa_only != 0 {
                pqc_vault::generate_signing_keypair_ml_dsa()
            } else {
                pqc_vault::generate_signing_keypair()
            };
            reply_key_pair(env, &status, outcome)
        })
        .resolve::<NullOnFailure>()
}

/// `static native byte[] seal(byte[] data, byte[] publicKey, byte[] aad, int legacyV1, byte[] status)`
///
/// A `legacyV1` that is not zero writes the 0.1.x format, which cannot carry
/// associated data; the Java side refuses that combination before calling.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_cjmont_pqcvault_Native_seal<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    data: JByteArray<'caller>,
    public_key: JByteArray<'caller>,
    aad: JByteArray<'caller>,
    legacy_v1: jint,
    status: JByteArray<'caller>,
) -> JByteArray<'caller> {
    unowned_env
        .with_env(|env| -> JniResult<_> {
            let data = read(env, &data)?;
            let public_key = read(env, &public_key)?;
            let aad = read(env, &aad)?;
            let outcome = if legacy_v1 != 0 {
                pqc_vault::seal_v1(&data, &public_key)
            } else {
                pqc_vault::seal_with_aad(&data, &public_key, &aad)
            };
            reply(env, &status, outcome)
        })
        .resolve::<NullOnFailure>()
}

/// `static native byte[] open(byte[] sealed, byte[] secretKey, byte[] aad, byte[] status)`
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_cjmont_pqcvault_Native_open<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    sealed: JByteArray<'caller>,
    secret_key: JByteArray<'caller>,
    aad: JByteArray<'caller>,
    status: JByteArray<'caller>,
) -> JByteArray<'caller> {
    unowned_env
        .with_env(|env| -> JniResult<_> {
            let sealed = read(env, &sealed)?;
            let secret_key = read(env, &secret_key)?;
            let aad = read(env, &aad)?;
            let outcome = pqc_vault::open_with_aad(&sealed, &secret_key, &aad);
            reply(env, &status, outcome)
        })
        .resolve::<NullOnFailure>()
}

/// `static native byte[] sign(byte[] message, byte[] secretKey, byte[] context, byte[] status)`
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_cjmont_pqcvault_Native_sign<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    message: JByteArray<'caller>,
    secret_key: JByteArray<'caller>,
    context: JByteArray<'caller>,
    status: JByteArray<'caller>,
) -> JByteArray<'caller> {
    unowned_env
        .with_env(|env| -> JniResult<_> {
            let message = read(env, &message)?;
            let secret_key = read(env, &secret_key)?;
            let context = read(env, &context)?;
            let outcome = pqc_vault::sign_with_context(&message, &secret_key, &context);
            reply(env, &status, outcome)
        })
        .resolve::<NullOnFailure>()
}

/// `static native int verify(byte[] message, byte[] signature, byte[] publicKey, byte[] context)`
///
/// `1` for a valid signature, `0` for an invalid one, the negated status code
/// for an error. `-INTERNAL` also stands for a failure of the JNI layer or a
/// caught panic: a failed verification must never read as a valid one, so the
/// default return value (`0`) is not used for anything but "invalid".
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_cjmont_pqcvault_Native_verify<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    message: JByteArray<'caller>,
    signature: JByteArray<'caller>,
    public_key: JByteArray<'caller>,
    context: JByteArray<'caller>,
) -> jint {
    unowned_env
        .with_env(|env| -> JniResult<Verdict> {
            let message = read(env, &message)?;
            let signature = read(env, &signature)?;
            let public_key = read(env, &public_key)?;
            let context = read(env, &context)?;
            Ok(Verdict(
                match pqc_vault::verify_with_context(&message, &signature, &public_key, &context) {
                    Ok(true) => 1,
                    Ok(false) => 0,
                    Err(error) => -jint::from(status_of(error)),
                },
            ))
        })
        .resolve::<NullOnFailure>()
        .0
}

/// The answer of `verify`. Its default, used when the body fails or panics, is
/// an error and not "invalid" or "valid".
struct Verdict(jint);

impl Default for Verdict {
    fn default() -> Self {
        Verdict(-jint::from(INTERNAL))
    }
}

/// `static native byte[] publicKeyFromSecret(byte[] secretKey, byte[] status)`
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_cjmont_pqcvault_Native_publicKeyFromSecret<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    secret_key: JByteArray<'caller>,
    status: JByteArray<'caller>,
) -> JByteArray<'caller> {
    unowned_env
        .with_env(|env| -> JniResult<_> {
            let secret_key = read(env, &secret_key)?;
            let outcome = pqc_vault::public_key_from_secret(&secret_key);
            reply(env, &status, outcome)
        })
        .resolve::<NullOnFailure>()
}

/// `static native byte[] nativeVersion()`: the version of this library, ASCII.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_cjmont_pqcvault_Native_nativeVersion<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JByteArray<'caller> {
    unowned_env
        .with_env(|env| -> JniResult<_> {
            env.byte_array_from_slice(env!("CARGO_PKG_VERSION").as_bytes())
        })
        .resolve::<NullOnFailure>()
}

/// `static native byte[] panicForTests(byte[] status)`: panics inside a guarded
/// body, to prove a panic is contained. Only in builds with the `test-hooks`
/// feature: a published JAR does not have it.
#[cfg(feature = "test-hooks")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_cjmont_pqcvault_Native_panicForTests<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    status: JByteArray<'caller>,
) -> JByteArray<'caller> {
    unowned_env
        .with_env(|env| -> JniResult<JByteArray<'caller>> {
            let _ = (&env, &status);
            panic!("deliberate panic to test containment")
        })
        .resolve::<NullOnFailure>()
}
