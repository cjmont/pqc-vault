/**
 * pqc-vault — hybrid post-quantum encryption and signatures for Node.js.
 *
 * Encryption combines X25519 with ML-KEM-768; signatures combine Ed25519 with
 * ML-DSA-65. In both cases an attacker has to break the classical and the
 * post-quantum scheme. The post-quantum primitives come from the
 * formally-verified libcrux backend.
 *
 * All functions accept any `Uint8Array` (a Node `Buffer` is a `Uint8Array`, so
 * Buffers work too) and resolve to a `Buffer` (which is itself a `Uint8Array`).
 * Every function returns a promise and never throws synchronously: a wrong
 * argument rejects the promise like any other failure. Options are a plain
 * object (`{ aad }`, `{ context }`); bytes passed in their place or a key the
 * function does not know are refused, never ignored. Every rejection is a
 * {@link PqcVaultError} with a stable `code`.
 */

import { types } from "node:util";

// The native addon loader is shipped alongside this file and kept external from
// the bundle, so its relative `require` of the platform `.node` stays correct.
import native from "../binding.js";

import {
  type BytesInput,
  type OpenOptions,
  type SealOptions,
  type SignatureOptions,
  type SigningKeypairOptions,
  checks,
  coreError,
  internalError,
} from "./shared.js";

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
  publicKey: Buffer;
  /** Secret key. Keep secret. */
  secretKey: Buffer;
}

const { bytes, sealArguments, openArguments, mlDsaOnly, signArguments, verifyArguments } = checks({
  // `isUint8Array` also recognises arrays created in another realm (a worker,
  // a vm context), which `instanceof` does not.
  isUint8Array: (value): value is Uint8Array => types.isUint8Array(value),
  isAnyArrayBuffer: (value) => types.isAnyArrayBuffer(value),
  bytesName: "Uint8Array or Buffer",
});

/** Run a native call, converting whatever it rejects with. */
async function call<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (error) {
    // Anything unexpected is reported as an internal error, without passing an
    // unknown native message through.
    throw coreError(error) ?? internalError();
  }
}

// ---- Encryption (X25519 + ML-KEM-768) ----

/**
 * Generate a fresh hybrid encryption keypair (X25519 + ML-KEM-768).
 */
export async function generateKeypair(): Promise<KeyPair> {
  return call(() => native.generateKeypair());
}

/**
 * Hybrid-encrypt `data` for the holder of `recipientPublicKey`.
 *
 * Internally: ephemeral X25519 + ML-KEM-768 encapsulation, combined via
 * HKDF-SHA256, then AES-256-GCM over the payload. The output is a versioned,
 * self-describing binary message.
 *
 * Rejects with `ERR_PQC_INVALID_KEY` if the public key is malformed or fails
 * validation (an ML-KEM key that fails the FIPS 203 input check, a low-order
 * or non-canonical X25519 key).
 */
export async function seal(
  data: BytesInput,
  recipientPublicKey: BytesInput,
  sealOptions?: SealOptions,
): Promise<Buffer> {
  const { message, publicKey, associated, legacyV1 } = sealArguments(data, recipientPublicKey, sealOptions);
  return call(() => native.seal(message, publicKey, associated, legacyV1));
}

/**
 * Decrypt a message produced by {@link seal} using `recipientSecretKey`.
 *
 * Opens both the current format and the one written by pqc-vault 0.1.x.
 *
 * Rejects with `ERR_PQC_DECRYPTION_FAILED` on any cryptographic failure (wrong
 * key, tampered ciphertext, tampered tag, different associated data) without
 * distinguishing the cause.
 */
export async function open(
  ciphertext: BytesInput,
  recipientSecretKey: BytesInput,
  openOptions?: OpenOptions,
): Promise<Buffer> {
  const { sealed, secretKey, associated } = openArguments(ciphertext, recipientSecretKey, openOptions);
  return call(() => native.open(sealed, secretKey, associated));
}

// ---- Signatures (Ed25519 + ML-DSA-65) ----

/**
 * Generate a fresh signing keypair (hybrid Ed25519 + ML-DSA-65 by default).
 */
export async function generateSigningKeypair(
  keypairOptions?: SigningKeypairOptions,
): Promise<KeyPair> {
  const only = mlDsaOnly(keypairOptions);
  return call(() => native.generateSigningKeypair(only));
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
): Promise<Buffer> {
  const { signed, key, purpose } = signArguments(message, secretKey, signatureOptions);
  return call(() => native.sign(signed, key, purpose));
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
  return call(() => native.verify(signed, candidate, key, purpose));
}

// ---- Keys ----

/**
 * Recompute the public key that belongs to a secret key.
 *
 * Works for encryption secret keys and hybrid signing secret keys. Use it to
 * recover a lost public key or to check that a public key really pairs with a
 * secret key you hold. Rejects with `ERR_PQC_UNSUPPORTED` for an ML-DSA-65-only
 * signing key, whose public key cannot be recomputed from the secret.
 */
export async function publicKeyFromSecret(secretKey: BytesInput): Promise<Buffer> {
  const key = bytes("secretKey", secretKey);
  return call(() => native.publicKeyFromSecret(key));
}
