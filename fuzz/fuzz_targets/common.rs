//! What the fuzz targets share: the fixed test keys and a way to turn fuzzer bytes into a
//! damaged copy of a valid blob.

use std::sync::LazyLock;

/// Keys, messages and signatures written by pqc-vault 0.2.0 (test-only material).
pub struct Fixture {
    pub message: Vec<u8>,
    pub aad: Vec<u8>,
    pub context: Vec<u8>,
    pub kem_public: Vec<u8>,
    pub kem_secret: Vec<u8>,
    pub sealed_v2: Vec<u8>,
    pub sealed_v2_aad: Vec<u8>,
    pub sealed_v1: Vec<u8>,
    pub hybrid_sign_public: Vec<u8>,
    pub hybrid_sign_secret: Vec<u8>,
    pub hybrid_signature: Vec<u8>,
    pub hybrid_signature_context: Vec<u8>,
    pub ml_dsa_sign_public: Vec<u8>,
    pub ml_dsa_sign_secret: Vec<u8>,
    pub ml_dsa_signature: Vec<u8>,
}

pub static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    let json: serde_json::Value = serde_json::from_str(include_str!(
        "../../crates/pqc-vault-core/tests/vectors/interop-0.2.0.json"
    ))
    .expect("fixture json");
    let field = |name: &str| hex::decode(json[name].as_str().expect(name)).expect(name);
    Fixture {
        message: field("message_hex"),
        aad: field("aad_hex"),
        context: field("context_hex"),
        kem_public: field("kem_public"),
        kem_secret: field("kem_secret"),
        sealed_v2: field("sealed_v2"),
        sealed_v2_aad: field("sealed_v2_aad"),
        sealed_v1: field("sealed_v1"),
        hybrid_sign_public: field("hybrid_sign_public"),
        hybrid_sign_secret: field("hybrid_sign_secret"),
        hybrid_signature: field("hybrid_signature"),
        hybrid_signature_context: field("hybrid_signature_context"),
        ml_dsa_sign_public: field("ml_dsa_sign_public"),
        ml_dsa_sign_secret: field("ml_dsa_sign_secret"),
        ml_dsa_signature: field("ml_dsa_signature"),
    }
});

/// A copy of `base` damaged as `edits` says: every three bytes are an offset (two bytes, taken
/// modulo the length) and a value to XOR there. One byte left over truncates the blob to that
/// fraction of its length; two bytes left over are appended.
///
/// Random bytes almost never get past a blob's header. This starts from a blob the library
/// accepts, so the fuzzer spends its time on the checks behind the header.
pub fn damaged(base: &[u8], edits: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    let mut chunks = edits.chunks_exact(3);
    for chunk in &mut chunks {
        let at = usize::from(u16::from_le_bytes([chunk[0], chunk[1]])) % out.len();
        out[at] ^= chunk[2];
    }
    match chunks.remainder() {
        [fraction] => out.truncate(out.len() * usize::from(*fraction) / 256),
        extra @ [_, _] => out.extend_from_slice(extra),
        _ => {}
    }
    out
}

/// The fuzzer's input as a blob: the bytes as they are, or one of `bases` damaged by them.
pub fn blob(data: &[u8], bases: &[&[u8]]) -> Vec<u8> {
    let Some((&selector, rest)) = data.split_first() else {
        return Vec::new();
    };
    match usize::from(selector) % (bases.len() + 1) {
        0 => rest.to_vec(),
        n => damaged(bases[n - 1], rest),
    }
}
