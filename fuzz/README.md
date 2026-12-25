# Fuzz targets

Three [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets that feed
arbitrary and damaged bytes to every function of the public API that parses
something.

| Target | Input is used as | Must hold |
| --- | --- | --- |
| `open` | a sealed message; a secret key | No panic. Only the messages the key really received open, and a damaged key never turns a message into a different plaintext. |
| `verify` | a signature; a public key; a message | No panic. Only the signature, the key and the message that were really used verify. |
| `keys` | a recipient public key; a secret key of any kind | No panic, no hang. What an accepted key seals has the documented size; what an accepted hybrid signing key signs verifies under the public key derived from it. |

Random bytes almost never get past the header of a blob. Each target therefore
also takes a valid blob (from `tests/vectors/interop-0.2.0.json`, test-only
keys) and lets the fuzzer damage it: flip bytes at chosen offsets, truncate it,
extend it. No seed corpus is needed.

## Running

cargo-fuzz needs a nightly toolchain and works on Linux and macOS. The targets
are their own workspace, so the library itself never builds with nightly.

```sh
rustup toolchain install nightly
cargo install cargo-fuzz

cargo +nightly fuzz run open   -- -max_total_time=300
cargo +nightly fuzz run verify -- -max_total_time=300
cargo +nightly fuzz run keys   -- -max_total_time=300
```

On Windows, run them in a container:

```sh
docker run --rm -v "$PWD:/src" -w /src rust:bookworm sh -c \
  "rustup toolchain install nightly --profile minimal && cargo install cargo-fuzz && \
   cargo +nightly fuzz run open -- -max_total_time=300"
```

A failure writes the input that caused it to `fuzz/artifacts/<target>/`;
`cargo +nightly fuzz run <target> <file>` reproduces it.

---

🇪🇸 Tres objetivos de fuzzing que entregan bytes arbitrarios y blobs válidos
dañados a todas las funciones de la API que interpretan una entrada. Nada puede
provocar un pánico ni colgarse; solo se abre o se verifica lo que de verdad se
cifró o se firmó. Se ejecutan con `cargo +nightly fuzz run <objetivo>` (Linux y
macOS; en Windows, dentro de un contenedor como en el ejemplo de arriba).
