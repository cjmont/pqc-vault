# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.5] - 2026-12-24

### Security

- Backend updated from libcrux 0.0.9 to **0.0.13** (`libcrux-ml-kem`, `libcrux-ml-dsa`, and transitively
  `libcrux-sha3` 0.0.13 and `libcrux-secrets` 0.0.9). This picks up the fixes for RUSTSEC-2026-0207 and
  RUSTSEC-2026-0208 (`libcrux-sha3`) and RUSTSEC-2026-0212 (`libcrux-secrets`: constant-time swap/select
  on aarch64, which is the path Android and Apple Silicon builds take).
- `x25519-dalek` 2.0.1 to **3.0** (`curve25519-dalek` 5.1.0, RUSTSEC-2026-0620) and `ctutils` to 0.4.9
  (RUSTSEC-2026-0385, constant-time mask generation, pulled in by `hkdf`/`sha2`). `sha2` 0.11.3.
  `cargo audit` reports no vulnerabilities for this release.
- The npm package and its prebuilt binaries move from 0.1.1 to 0.1.5 and ship the same backend as the
  crate. 0.1.1 was the last npm release and still carried libcrux 0.0.9.

### Fixed

- npm: the native loader (`binding.js`) checked the platform packages against version `0.1.0`. It is
  regenerated and now matches the published version.

### Compatibility

- No API or wire-format change. Key blobs, sealed messages and signatures from 0.1.4 keep working, and
  0.1.4 peers accept what 0.1.5 produces: a new `tests/interop.rs` checks both directions against
  material generated with 0.1.4, on top of the NIST ACVP vectors.
- New `tests/classical.rs` pins X25519 (RFC 7748) and HKDF-SHA256 (RFC 5869) to their RFC test vectors,
  so a dependency bump that changed the classical half would fail the build.
- Rust 1.88 or newer is required to build the crate (from libcrux 0.0.13 and `sha2` 0.11.3).

## [0.1.0] - 2026-06-14

### Added

- Hybrid public-key encryption (`generateKeypair`, `seal`, `open`) combining
  **X25519** and **ML-KEM-768** via HKDF-SHA256 into an AES-256-GCM sealed box,
  with a versioned, self-describing `PQCV` wire format and the full header bound
  as AEAD AAD.
- Post-quantum signatures (`generateSigningKeypair`, `sign`, `verify`) using
  **ML-DSA-65** (pure variant) with a fixed domain-separation context and a
  versioned `PQCS` signature format.
- Rust core (`pqc-vault-core`) over the formally-verified libcrux backend plus
  RustCrypto for X25519 / AES-GCM / HKDF; primitives are never hand-rolled.
- Node.js binding via napi-rs; every operation runs on the libuv thread pool and
  returns a real `Promise`. Inputs accept `Uint8Array` or `Buffer`.
- Dual ESM + CommonJS distribution with generated TypeScript declarations.
- **ACVP conformance** against the official NIST vectors for ML-KEM-768 and
  ML-DSA-65 (130/130 passing), with vendored vectors pinned by SHA-256.
- Property tests: roundtrip, wrong-key rejection, ciphertext/tag tamper
  detection, and cross-type key-misuse rejection.
- CI (Rust fmt/clippy/tests + Node matrix on Linux/macOS/Windows × Node 20/22).
- Release pipeline with multi-platform prebuilds, **npm provenance** (SLSA), and
  **cosign** keyless signing of prebuilt binaries.

[Unreleased]: https://github.com/cjmont/pqc-vault/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/cjmont/pqc-vault/releases/tag/v0.1.0
