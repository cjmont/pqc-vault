# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The crate (crates.io) and the npm package share one version number from 0.1.5 on.

## [Unreleased]

### Documentation

- The React and Angular tutorials show the sample as it runs: screenshots of
  the form before and after sending, a diagram of what the page and the server
  do, the bytes of the request and of the answer, what the page downloads and
  when, and the time of the first call in Chromium, Firefox and WebKit. The
  screenshots and the numbers are taken from the samples by
  `scripts/tutorial-media.mjs`.

### Changed

- The React and Angular samples have a small style sheet. The Angular sample
  turns off the inlining of critical CSS, which its Content-Security-Policy
  would block.
- `scripts/verify-published.mjs` installs again when npm skipped the platform
  package, which can happen seconds after a release.

## [0.3.0] - 2026-12-26

0.3.0 adds the browser. Nothing changes in what is written or read: sealed
messages, keys and signatures are the ones of 0.2.0, in every language, and
the crate, the Python package and the Java package carry the same code as
their 0.2.0 with the new version number.

### Added

- `pqc-vault/web` in the npm package: the same Rust core compiled to
  WebAssembly, for browsers, web workers and any JavaScript runtime with
  WebAssembly. It has the functions, options and error codes of the Node entry
  and reads and writes the same bytes. Every function is asynchronous and
  resolves to a plain `Uint8Array`.
  - Nothing to configure: no `init()` call, no `.wasm` file to serve and no
    bundler plugin. The WebAssembly travels inside the JavaScript, compressed,
    and starts on the first call. Built and run with Vite 8, Next.js 16
    (Turbopack and webpack) and Angular 22.
  - A page with a Content-Security-Policy needs `'wasm-unsafe-eval'` in
    `script-src`. Without it, or where WebAssembly does not exist, calls
    reject with the new code `ERR_PQC_WASM_UNAVAILABLE`, and a later call tries
    again.
  - Secret keys and plain text are wiped from the WebAssembly memory when a
    call ends. If the core ever stops unexpectedly, the call rejects with
    `ERR_PQC_INTERNAL` and the next call runs on a new instance.
  - The module adds 291 KB to a bundle (214 KB gzipped) as a chunk of its own
    when it is imported lazily.
- In a bundle built for the browser, `import ... from "pqc-vault"` now resolves
  to a small module whose functions reject with `ERR_PQC_UNSUPPORTED` and a
  message that names `pqc-vault/web`, instead of failing to load a native
  addon. The two entries are not swapped silently because the Node entry
  returns `Buffer` and the web entry returns `Uint8Array`.
- Sample projects with their own tests in a real browser: `examples/react`
  (Vite), `examples/nextjs` (App Router) and `examples/angular`. Each encrypts
  a form in the page to the server's public key, opens it on the server with
  the native entry and verifies a signed receipt in the page.
- Tests of the web entry: the same suite under Node and inside Chromium,
  Firefox and WebKit, in a page with the recommended policy, in a page with a
  policy that forbids WebAssembly, and in a web worker. Each browser also
  exchanges messages and signatures with the native entry in both directions.

- A Python package, `pqc-vault` (imported as `pqc_vault`), in
  `crates/pqc-vault-py`: a PyO3 binding over the same core as the crate and the
  npm package. It writes and reads the same sealed messages and signatures.
  One wheel per platform serves every CPython from 3.9 on: Linux (glibc and
  musl), macOS and Windows, on x64 and arm64, plus a source distribution. It
  has type hints and no dependencies, releases the global interpreter lock
  while it works, and raises subclasses of `PqcVaultError` that carry the same
  codes as the npm package. `.github/workflows/python.yml` builds it, tests
  every wheel on its own platform and publishes with PyPI trusted publishing.
  Published on PyPI as `pqc-vault` 0.2.0: `pip install pqc-vault`.

- A Java package, `io.github.cjmont:pqc-vault`, in `packages/pqc-vault-java`
  with its JNI binding in `crates/pqc-vault-jni`, over the same core as the
  other packages. It writes and reads the same sealed messages and signatures.
  One JAR with no dependencies runs on Java 8 and newer and carries the native
  library for Linux (glibc and musl), macOS and Windows, on x64 and arm64. The
  library is unpacked and loaded on first use. Every method is static and
  thread safe; failures are subclasses of `PqcVaultException` that carry the
  same codes as the npm and Python packages. `.github/workflows/java.yml`
  builds the eight libraries, runs the tests on every platform with the
  library loaded from the JAR, and publishes to Maven Central. The build is
  reproducible: the JAR that is signed is byte for byte the one that was
  tested. Published on Maven Central as `io.github.cjmont:pqc-vault` 0.2.0.

### Changed

- The Node entry of the npm package shares its argument checks and its error
  type with the web entry. Its behaviour is the one of 0.2.0.
- Next.js: a server route that imports `pqc-vault` needs
  `serverExternalPackages: ["pqc-vault"]` in `next.config`, because the entry
  loads a native addon. This was already the case with 0.2.0 and is now
  documented and covered by the Next.js sample.

### Documentation

- Four tutorials in English and Spanish: post-quantum encryption in the
  browser, in React, in Next.js and in Angular. The files they show are
  compared with the sample projects on every build of the site.
- Six more Java tutorials, each in English and Spanish: ML-KEM in Java, ML-DSA
  in Java, encrypting a file (in one call, in parts for a large file, and
  signed), encrypting a database column in Spring Boot, post-quantum
  encryption on Java 8, 11, 17 and 21, and key rotation. Every program in them
  runs in the tests of the Java package.
- A sample project for the Spring Boot tutorial in `examples/spring-boot`,
  with its own tests. CI builds it against the JAR of the same run, and the
  code blocks of the tutorial are compared with its files.
- Corrected which Java versions include ML-KEM and ML-DSA: besides JDK 24 and
  newer, Java 21 has them from the update 21.0.13 and Java 17 from 17.0.21
  (October 2026). The guide to the JDK and the Java tutorial said that Java 17
  and 21 did not have them.
- A banner for link previews: every page of the site names it as its
  `og:image`, and the README shows it under the title.
- A Java tutorial for pqc-vault in English and Spanish, and Java on the home
  page and in the README. Their examples run in the tests of the Java package.
- Nine figures on the documentation site, in English and Spanish, each with a
  light and a dark variant: signature sizes, bytes sent to agree on a key, the
  layout of a sealed message, the hybrid key derivation, harvest now and
  decrypt later, Mosca's inequality, migration deadlines, Grover's algorithm
  against AES, and the estimates for Shor's algorithm. They are drawn from
  their numbers by `scripts/figures.mjs`, and every figure carries its
  description in words for readers and crawlers that do not see images.
- A guide for Java programmers, in English and Spanish: what the JDK includes
  for post-quantum cryptography and since which version, with ML-KEM and
  ML-DSA examples that CI runs on JDK 25. It points to the pqc-vault package
  for Java.
- A Python tutorial in English and Spanish, and Python on the home page and in
  the README. Their examples run in the tests of the Python package.

- Ten more guides on the documentation site, each in English and Spanish: the
  NIST standards, ML-KEM and Kyber, ML-DSA signatures, hybrid encryption,
  harvest now and decrypt later, Shor's algorithm, AES-256 and Grover's
  algorithm, migration deadlines and steps, and step-by-step tutorials for
  Node.js and Rust. Every JavaScript example runs in CI; the Rust examples
  were compiled and run against the published crate.

## [0.2.0] - 2026-12-25

0.2.0 reads everything 0.1.x wrote. What it writes by default is new, and 0.1.x
cannot read it: see "Upgrading from 0.1.x" before deploying to a system where
both versions run.

### Upgrading from 0.1.x

- **Sealed messages.** `seal` now writes suite 2. `open` reads suite 1 and
  suite 2, so nothing stored has to be re-encrypted. A 0.1.x reader rejects
  suite 2 cleanly (invalid ciphertext). Upgrade every reader first, or keep
  writing the old format meanwhile with `seal(data, key, { suite: 1 })`
  (Rust: `seal_v1`).
- **Encryption keys** do not change. Existing key pairs keep working.
- **Signing keys.** `generateSigningKeypair()` now returns a hybrid
  Ed25519 + ML-DSA-65 key pair, and its signatures are hybrid. Existing
  ML-DSA-65 keys and signatures keep working: `sign` and `verify` follow the
  key they are given. A 0.1.x verifier cannot use hybrid keys; for those, keep
  generating `generateSigningKeypair({ algorithm: "ml-dsa-65" })`
  (Rust: `generate_signing_keypair_ml_dsa`).
- **Sizes.** A hybrid signature is 3379 bytes (was 3315), a hybrid signing
  public key 1990 bytes (was 1958) and its secret key 70 bytes (was 4038).
  Encryption keys and the 1155 bytes a sealed message adds are unchanged.
- **Node errors.** Every failure is now a `PqcVaultError` with a stable `code`
  (`ERR_PQC_...`). Code that matched on `error.code === "GenericFailure"` or on
  message text must switch to the new codes. A wrong argument type now rejects
  the returned promise instead of throwing synchronously.
- **Node options.** The last argument of `seal`, `open`, `sign`, `verify` and
  `generateSigningKeypair` is an options object and is checked: an unknown
  name, or bytes passed where the object goes, is refused with
  `ERR_PQC_INVALID_ARGUMENT`. 0.1.x took no options and ignored extra
  arguments.
- **Rust errors.** `Error` is `#[non_exhaustive]` and has three new variants
  (`MessageTooLarge`, `ContextTooLong`, `Unsupported`): add a wildcard arm to
  exhaustive matches.
- **Requirements.** Node.js 20 or newer (was 18). Rust 1.89 or newer.

### Security

- **Public keys are validated before use.** `seal` now refuses an ML-KEM-768
  encapsulation key that fails the input check of FIPS 203 (section 7.2), an
  X25519 key that is not canonically encoded, and an X25519 key of low order.
  Before, such keys were accepted; with a low-order X25519 key the classical
  half of the hybrid contributed a value anyone can compute.
- **Secret keys are validated before use.** Decoding a secret key runs the
  decapsulation-key check of FIPS 203 (section 7.3), and `open` refuses a
  message whose ephemeral X25519 key is of low order.
- **A sealed message is tied to the key it was sealed to (suite 2).** The key
  derivation now includes a hash of the recipient public key. In suite 1 two
  different encodings of a public key led to the same message key.
- **Signatures are hybrid.** A signature made with a 0.2.0 key is valid only if
  its Ed25519 half and its ML-DSA-65 half both verify, so forging one takes
  breaking both. 0.1.x signatures were ML-DSA-65 only.
- **Secrets are wiped on every path.** Shared secrets, derived keys, seeds,
  decoded secret keys and expanded signing keys are zeroized when they go out
  of scope, on error paths too. This is best effort: it covers the copies this
  library holds, not the ones your application keeps or the ones a primitive
  leaves on its own stack.
- **Node options are never silently ignored.** A misspelt option name, or a
  context passed directly instead of as `{ context }`, is refused. Ignoring it
  would sign or verify without the context the caller meant. Options are read
  from the object itself, never from its prototype.
- **A panic no longer takes the Node process down.** The addon was built with
  `panic = "abort"`; a panic anywhere in native code ended the process. Panics
  now unwind, are caught at the boundary, and reject the promise with
  `ERR_PQC_INTERNAL`.
- Messages above the AES-GCM limit (2^36 - 32 bytes) are refused with
  `MessageTooLarge` instead of being encrypted.
- Dependencies: `aes-gcm` 0.11, `ed25519-dalek` 3.0, `getrandom` 0.4, on top of
  the updates in 0.1.5. `cargo audit` reports no vulnerabilities.

### Added

- **Associated data.** `seal(data, key, { aad })` and
  `open(sealed, key, { aad })` (Rust: `seal_with_aad`, `open_with_aad`).
  The bytes are authenticated with the message but not stored in it; a blob
  moved to another record, tenant or field fails to open.
- **Signature context.** `sign(message, key, { context })` and
  `verify(message, signature, key, { context })` (Rust: `sign_with_context`,
  `verify_with_context`), up to 255 bytes. A signature only verifies under the
  context it was made with.
- `publicKeyFromSecret(secretKey)` (Rust: `public_key_from_secret`) recomputes
  the public key of an encryption or hybrid signing secret key.
- Rust: `ensure_valid` and `ensure_valid_with_context` return
  `Err(Error::VerificationFailed)` for a signature that is not valid, so a
  check can be written with `?`. `verify` keeps returning `Ok(false)`.
- Node: `PqcVaultError` and the `PqcVaultErrorCode` type, exported.
- Prebuilt binaries for four more platforms: Linux musl (Alpine) on x64 and
  arm64, macOS on Intel, Windows on arm64. Eight in total.
- A documentation site, in English and Spanish:
  <https://cjmont.github.io/pqc-vault/>. Besides the reference of the library
  it has three guides (post-quantum encryption, quantum computing and
  encryption, quantum encryption compared with post-quantum encryption) and
  `llms.txt` / `llms-full.txt` for AI assistants. It is generated from
  `site/` by `scripts/build-docs.mjs`.

### Changed

- Node: the two glibc binaries need glibc 2.17 or newer (checked on every
  build). Before, they needed the glibc of the build machine.
- Node: `exports` carries separate type declarations for `import` and
  `require`.
- Node: the supported range is tested on Node 20, 22, 24 and 26.
- Rust: the crate declares `rust-version = "1.89"`.

### Verification

- NIST ACVP vectors: 150 of 150, now including the ML-KEM-768 key-check
  vectors (encapsulation and decapsulation keys).
- Project Wycheproof vectors for X25519, Ed25519, AES-256-GCM, HKDF-SHA256,
  ML-KEM-768 and ML-DSA-65: 1653 of 1653. Seventeen ML-DSA vectors that need
  the external-mu interface are not run. The invalid ML-KEM keys and the
  low-order and non-canonical X25519 points among them are also given to the
  library, which must refuse them.
- Published test vectors for the classical half: X25519 (RFC 7748),
  HKDF-SHA256 (RFC 5869), Ed25519 (RFC 8032), AES-256-GCM (the GCM
  specification).
- An independent re-implementation of both suites and of the hybrid signature
  inside the test suite: what the library produces is opened and verified by
  it, and the reverse.
- Every single-bit change of a sealed message and of a secret key is tried;
  every low-order X25519 point is tried on both sides; truncated, extended and
  randomly corrupted inputs never panic and never open.
- Fuzz targets (cargo-fuzz) for `open`, `verify` and every function that takes
  a key, in `fuzz/`. They start from valid blobs and damage them, and check
  more than the absence of panics: nothing forged may open or verify. A
  session of about 340,000 executions before this release found nothing.
- Interoperability fixtures written by 0.1.4 and by 0.2.0 are read on every
  run, and a published 0.1.x was exercised against 0.2.0 in both directions.

### Build and release

- CI runs the core tests on x86-64 and arm64 (Linux, macOS, Windows), checks
  the minimum Rust version, runs `cargo audit`, and builds all eight binaries
  and runs the Node tests against each one on its own platform. It also runs
  weekly.
- A release runs the tests and the advisory check first, refuses a tag that
  does not match every version in the repository, publishes the crate and the
  npm packages from the same tag, and then installs the published package on
  four platforms and runs it.
- Actions are pinned by commit. Dependabot watches Cargo, npm, the actions and
  the build image.
- CI checks that the documentation site matches its sources and runs every
  Node example printed on it. The site is deployed to GitHub Pages from
  `main`, and only once the version it documents is on npm and on crates.io.
- `publish-crate.yml` publishes the crate from an existing tag, by hand. It is
  there for tags whose release workflow has no crate job (0.1.5).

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

## [0.1.4] - 2026-07-06

Crate only (crates.io); no code change.

- Documentation: examples for healthcare, legal e-signature, government
  credentials, firmware signing and messaging.

## [0.1.3] - 2026-07-06

Crate only (crates.io); no code change.

- Documentation: a runnable rustdoc example on every public function.

## [0.1.2] - 2026-07-06

Crate only (crates.io); no code change.

- Documentation: detailed usage examples in the crate README.

## [0.1.1] - 2026-06-14

- npm: re-release of 0.1.0 with valid build provenance. No code change.
- The Rust core is published to crates.io as `pqc-vault` (2026-07-06).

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

[Unreleased]: https://github.com/cjmont/pqc-vault/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/cjmont/pqc-vault/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/cjmont/pqc-vault/compare/v0.1.5...v0.2.0
[0.1.5]: https://github.com/cjmont/pqc-vault/compare/v0.1.1...v0.1.5
[0.1.4]: https://crates.io/crates/pqc-vault/0.1.4
[0.1.3]: https://crates.io/crates/pqc-vault/0.1.3
[0.1.2]: https://crates.io/crates/pqc-vault/0.1.2
[0.1.1]: https://github.com/cjmont/pqc-vault/releases/tag/v0.1.1
[0.1.0]: https://github.com/cjmont/pqc-vault/releases/tag/v0.1.0
