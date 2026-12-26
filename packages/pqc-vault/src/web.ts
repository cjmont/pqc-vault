/**
 * pqc-vault for the browser: the same hybrid post-quantum encryption and
 * signatures as the Node.js entry, compiled to WebAssembly.
 *
 * `import { seal } from "pqc-vault/web"` runs the same Rust core as
 * `import { seal } from "pqc-vault"` and reads and writes the same bytes: what
 * one seals or signs, the other opens or verifies. The functions, their
 * options and their error codes are the same. Two things differ:
 *
 * - Every function resolves to a plain `Uint8Array`. A browser has no `Buffer`.
 * - The WebAssembly module starts on the first call, not on import. If it
 *   cannot start (a Content-Security-Policy without `'wasm-unsafe-eval'`, a
 *   browser without WebAssembly), every call rejects with
 *   `ERR_PQC_WASM_UNAVAILABLE`.
 *
 * It runs wherever there is WebAssembly, `crypto.getRandomValues()` and
 * `DecompressionStream`: current browsers, web workers, and Node.js 20 or
 * later, where it is what a server render of browser code runs.
 *
 * Every function returns a promise and never throws synchronously: a wrong
 * argument rejects the promise like any other failure. Every rejection is a
 * {@link PqcVaultError} with a stable `code`.
 */

import {
  type BytesInput,
  type OpenOptions,
  type SealOptions,
  type SignatureOptions,
  type SigningKeypairOptions,
  checks,
} from "./shared.js";
import { call } from "./wasm-runtime.js";

export { PqcVaultError } from "./shared.js";
export type {
  BytesInput,
  OpenOptions,
  PqcVaultErrorCode,
  SealOptions,
  SignatureOptions,
  SigningKeypairOptions,
} from "./shared.js";

/** A keypair. Both fields are self-describing binary blobs. */
export interface KeyPair {
  /** Public key, safe to share. */
  publicKey: Uint8Array;
  /** Secret key. Keep secret. */
  secretKey: Uint8Array;
}

// `instanceof` fails for bytes that come from another realm (an iframe, a
// worker message); the class name that Object.prototype.toString reads from a
// typed array cannot be faked by an ordinary object.
const tag = (value: unknown): string => Object.prototype.toString.call(value);

const { bytes, sealArguments, openArguments, mlDsaOnly, signArguments, verifyArguments } = checks({
  isUint8Array: (value): value is Uint8Array => ArrayBuffer.isView(value) && tag(value) === "[object Uint8Array]",
  isAnyArrayBuffer: (value) => tag(value) === "[object ArrayBuffer]" || tag(value) === "[object SharedArrayBuffer]",
  bytesName: "Uint8Array",
});

const NONE = new Uint8Array(0);

// ---- Encryption (X25519 + ML-KEM-768) ----

/**
 * Generate a fresh hybrid encryption keypair (X25519 + ML-KEM-768).
 */
export async function generateKeypair(): Promise<KeyPair> {
  return call((wasm) => {
    const [publicKey, secretKey] = wasm.generateKeypair();
    return { publicKey, secretKey };
  });
}

/**
 * Hybrid-encrypt `data` for the holder of `recipientPublicKey`.
 *
 * Internally: ephemeral X25519 + ML-KEM-768 encapsulation, combined via
 * HKDF-SHA256, then AES-256-GCM over the payload. The output is a versioned,
 * self-describing binary message, the same one the Node.js entry writes.
 *
 * Rejects with `ERR_PQC_INVALID_KEY` if the public key is malformed or fails
 * validation (an ML-KEM key that fails the FIPS 203 input check, a low-order
 * or non-canonical X25519 key).
 */
export async function seal(
  data: BytesInput,
  recipientPublicKey: BytesInput,
  sealOptions?: SealOptions,
): Promise<Uint8Array> {
  const { message, publicKey, associated, legacyV1 } = sealArguments(data, recipientPublicKey, sealOptions);
  return call((wasm) => wasm.seal(message, publicKey, associated ?? NONE, legacyV1));
}

/**
 * Decrypt a message produced by `seal` using `recipientSecretKey`.
 *
 * Opens both the current format and the one written by pqc-vault 0.1.x.
 *
 * Rejects with `ERR_PQC_DECRYPTION_FAILED` on any cryptographic failure (wrong
 * key, tampered ciphertext, tampered tag, different associated data) without
 * distinguishing the cause.
 *
 * A secret key in a page is within reach of every script of that page. Open
 * in the browser only what is meant to be read there.
 */
export async function open(
  ciphertext: BytesInput,
  recipientSecretKey: BytesInput,
  openOptions?: OpenOptions,
): Promise<Uint8Array> {
  const { sealed, secretKey, associated } = openArguments(ciphertext, recipientSecretKey, openOptions);
  return call((wasm) => wasm.open(sealed, secretKey, associated ?? NONE));
}

// ---- Signatures (Ed25519 + ML-DSA-65) ----

/**
 * Generate a fresh signing keypair (hybrid Ed25519 + ML-DSA-65 by default).
 */
export async function generateSigningKeypair(keypairOptions?: SigningKeypairOptions): Promise<KeyPair> {
  const only = mlDsaOnly(keypairOptions);
  return call((wasm) => {
    const [publicKey, secretKey] = wasm.generateSigningKeypair(only);
    return { publicKey, secretKey };
  });
}

/**
 * Sign `message` with a signing secret key. Returns a versioned,
 * self-describing signature blob. The scheme follows the key: a hybrid key
 * gives a hybrid signature, an ML-DSA-65 key gives the 0.1.x signature.
 */
export async function sign(
  message: BytesInput,
  secretKey: BytesInput,
  signatureOptions?: SignatureOptions,
): Promise<Uint8Array> {
  const { signed, key, purpose } = signArguments(message, secretKey, signatureOptions);
  return call((wasm) => wasm.sign(signed, key, purpose ?? NONE));
}

/**
 * Verify a `signature` over `message` against a signing public key.
 *
 * Resolves to `true`/`false`: always check the result. A malformed signature,
 * a different message or a different context resolve to `false`; a malformed
 * public key rejects with `ERR_PQC_INVALID_KEY`.
 */
export async function verify(
  message: BytesInput,
  signature: BytesInput,
  publicKey: BytesInput,
  signatureOptions?: SignatureOptions,
): Promise<boolean> {
  const { signed, candidate, key, purpose } = verifyArguments(message, signature, publicKey, signatureOptions);
  return call((wasm) => wasm.verify(signed, candidate, key, purpose ?? NONE));
}

// ---- Keys ----

/**
 * Recompute the public key that belongs to a secret key.
 *
 * Works for encryption secret keys and hybrid signing secret keys. Rejects
 * with `ERR_PQC_UNSUPPORTED` for an ML-DSA-65-only signing key, whose public
 * key cannot be recomputed from the secret.
 */
export async function publicKeyFromSecret(secretKey: BytesInput): Promise<Uint8Array> {
  const key = bytes("secretKey", secretKey);
  return call((wasm) => wasm.publicKeyFromSecret(key));
}
