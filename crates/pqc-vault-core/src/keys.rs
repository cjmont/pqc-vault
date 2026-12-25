//! Hybrid key material: X25519 (classical) + ML-KEM-768 (post-quantum).
//!
//! A recipient holds a *static* hybrid keypair. Public and secret keys are
//! serialized as self-describing blobs so that passing the wrong key (public
//! where secret is expected, or a signing key to `seal`) fails cleanly instead
//! of producing garbage.
//!
//! Blob layout:
//! ```text
//! "PQCK" (4) | version (1) | keytype (1) | material...
//! ```

use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XSecret};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::rng;

/// Magic prefix for all key blobs.
pub const KEY_MAGIC: [u8; 4] = *b"PQCK";
/// Key blob format version.
pub const KEY_VERSION: u8 = 1;

// Key-type discriminants.
pub const KT_KEM_PUBLIC: u8 = 0x01;
pub const KT_KEM_SECRET: u8 = 0x02;
/// ML-DSA-65 only (the 0.1.x signing keys).
pub const KT_SIGN_PUBLIC: u8 = 0x03;
pub const KT_SIGN_SECRET: u8 = 0x04;
/// Hybrid Ed25519 + ML-DSA-65 signing keys.
pub const KT_HSIGN_PUBLIC: u8 = 0x05;
pub const KT_HSIGN_SECRET: u8 = 0x06;

// Component sizes.
pub const X25519_PK: usize = 32;
pub const X25519_SK: usize = 32;
pub const MLKEM_PK: usize = 1184;
pub const MLKEM_SK: usize = 2400;
pub const MLKEM_CT: usize = 1088;
pub const SHARED_SECRET: usize = 32;
/// Offset of the embedded encapsulation key inside an ML-KEM-768
/// decapsulation key (`dk_pke | ek | H(ek) | z`).
const MLKEM_SK_EK_OFFSET: usize = 1152;

/// Blob header length: magic + version + keytype.
pub(crate) const HDR: usize = 4 + 1 + 1;

/// Serialized KEM public-key blob length.
pub const KEM_PUBLIC_BLOB: usize = HDR + X25519_PK + MLKEM_PK;
/// Serialized KEM secret-key blob length.
pub const KEM_SECRET_BLOB: usize = HDR + X25519_SK + MLKEM_SK;

/// A recipient's decoded public key. The ML-KEM part has passed the FIPS 203
/// encapsulation-key check.
pub struct KemPublicKey {
    pub x25519: [u8; X25519_PK],
    pub mlkem: MlKem768PublicKey,
}

/// A recipient's decoded secret key. Both parts wipe themselves on drop.
pub struct KemSecretKey {
    pub x25519: XSecret,
    pub mlkem: MlKem768PrivateKey,
}

pub(crate) fn write_header(out: &mut Vec<u8>, keytype: u8) {
    out.extend_from_slice(&KEY_MAGIC);
    out.push(KEY_VERSION);
    out.push(keytype);
}

/// The key type of a blob with a valid `PQCK` header, without checking its
/// length. Used to dispatch on the kind of key the caller passed.
pub(crate) fn key_type(blob: &[u8]) -> Result<u8> {
    if blob.len() < HDR || blob[0..4] != KEY_MAGIC || blob[4] != KEY_VERSION {
        return Err(Error::InvalidKey);
    }
    Ok(blob[5])
}

pub(crate) fn check_header(blob: &[u8], keytype: u8, total: usize) -> Result<()> {
    if blob.len() != total
        || blob[0..4] != KEY_MAGIC
        || blob[4] != KEY_VERSION
        || blob[5] != keytype
    {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

/// True if `u` is the canonical encoding of a Curve25519 u-coordinate: bit 255
/// clear and the value below p = 2^255 - 19. X25519 itself accepts the other
/// encodings as aliases of a canonical one; refusing them removes that family
/// of look-alike key blobs. It does not make a key blob unique: a key shifted
/// by a low-order point is another canonical u-coordinate with the same
/// Diffie-Hellman results. That is what binding the public key blob into the
/// key derivation (suite 2) is for. Public data only, so no constant-time
/// requirement.
fn is_canonical_x25519(u: &[u8; X25519_PK]) -> bool {
    if u[31] & 0x80 != 0 {
        return false;
    }
    let at_or_above_p = u[31] == 0x7f && u[1..31].iter().all(|&b| b == 0xff) && u[0] >= 0xed;
    !at_or_above_p
}

/// Generate a fresh hybrid KEM keypair. Returns `(public_blob, secret_blob)`.
///
/// Use this for the wallet vault keypair that encrypts data at rest. Share the
/// public blob and guard the secret blob.
///
/// # Example
///
/// ```
/// use pqc_vault::generate_keypair;
///
/// let (public, secret) = generate_keypair()?;
/// assert_ne!(public, secret);
/// # Ok::<(), pqc_vault::Error>(())
/// ```
pub fn generate_keypair() -> Result<(Vec<u8>, Vec<u8>)> {
    // X25519 static keypair from system randomness.
    let x_sk_bytes = rng::secret_array::<X25519_SK>()?;
    let x_secret = XSecret::from(*x_sk_bytes);
    let x_public = XPublicKey::from(&x_secret);

    // ML-KEM-768 keypair from a 64-byte system seed. The seed is the whole
    // secret key in compressed form, so it is wiped like one.
    let kem_seed = rng::secret_array::<{ libcrux_ml_kem::KEY_GENERATION_SEED_SIZE }>()?;
    let kem_kp = mlkem768::generate_key_pair(*kem_seed);

    let mut public = Vec::with_capacity(KEM_PUBLIC_BLOB);
    write_header(&mut public, KT_KEM_PUBLIC);
    public.extend_from_slice(x_public.as_bytes());
    public.extend_from_slice(kem_kp.pk());

    let mut secret = Vec::with_capacity(KEM_SECRET_BLOB);
    write_header(&mut secret, KT_KEM_SECRET);
    secret.extend_from_slice(x_secret.as_bytes());
    secret.extend_from_slice(kem_kp.sk());

    Ok((public, secret))
}

/// Decode and validate a KEM public-key blob.
///
/// Besides the blob header this runs the FIPS 203 encapsulation-key check
/// (section 7.2: every coefficient of the key must be reduced modulo q), so a
/// corrupted or crafted ML-KEM key is rejected here instead of being used. The
/// X25519 part must be canonically encoded; low-order points are refused where
/// the key is used (`seal` rejects an all-zero Diffie-Hellman result).
pub fn decode_public(blob: &[u8]) -> Result<KemPublicKey> {
    check_header(blob, KT_KEM_PUBLIC, KEM_PUBLIC_BLOB)?;
    let mut x25519 = [0u8; X25519_PK];
    x25519.copy_from_slice(&blob[HDR..HDR + X25519_PK]);
    if !is_canonical_x25519(&x25519) {
        return Err(Error::InvalidKey);
    }
    let mlkem =
        MlKem768PublicKey::try_from(&blob[HDR + X25519_PK..]).map_err(|_| Error::InvalidKey)?;
    if !mlkem768::validate_public_key(&mlkem) {
        return Err(Error::InvalidKey);
    }
    Ok(KemPublicKey { x25519, mlkem })
}

/// Decode and validate a KEM secret-key blob.
///
/// Runs the FIPS 203 decapsulation-key check (section 7.3: the hash of the
/// embedded encapsulation key must match the stored one). The check depends on
/// the key alone, never on a message, so reporting it as a key error tells an
/// attacker nothing.
pub fn decode_secret(blob: &[u8]) -> Result<KemSecretKey> {
    check_header(blob, KT_KEM_SECRET, KEM_SECRET_BLOB)?;
    let mut x25519 = Zeroizing::new([0u8; X25519_SK]);
    x25519.copy_from_slice(&blob[HDR..HDR + X25519_SK]);
    let mlkem =
        MlKem768PrivateKey::try_from(&blob[HDR + X25519_SK..]).map_err(|_| Error::InvalidKey)?;
    // libcrux takes the ciphertext the key will be used with but only looks at
    // the key; an all-zero ciphertext keeps the check next to the decoding.
    let any_ct = MlKem768Ciphertext::from([0u8; MLKEM_CT]);
    if !mlkem768::validate_private_key(&mlkem, &any_ct) {
        return Err(Error::InvalidKey);
    }
    Ok(KemSecretKey {
        x25519: XSecret::from(*x25519),
        mlkem,
    })
}

/// Rebuild the public-key blob that belongs to a decoded secret key: the
/// X25519 public key is recomputed from the scalar, and the ML-KEM
/// encapsulation key is the copy embedded in the decapsulation key (already
/// checked against its hash by `decode_secret`).
pub fn public_blob_of(secret: &KemSecretKey) -> Vec<u8> {
    let mlkem: &[u8] = secret.mlkem.as_ref();
    let mut public = Vec::with_capacity(KEM_PUBLIC_BLOB);
    write_header(&mut public, KT_KEM_PUBLIC);
    public.extend_from_slice(XPublicKey::from(&secret.x25519).as_bytes());
    public.extend_from_slice(&mlkem[MLKEM_SK_EK_OFFSET..MLKEM_SK_EK_OFFSET + MLKEM_PK]);
    public
}
