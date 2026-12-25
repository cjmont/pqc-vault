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

/** A keypair. Both fields are self-describing binary blobs. */
export interface KeyPair {
  /** Public key, safe to share. */
  publicKey: Buffer;
  /** Secret key. Keep secret. */
  secretKey: Buffer;
}

/** Accepts `Uint8Array` or Node `Buffer`. */
export type BytesInput = Uint8Array;

/**
 * Stable, machine-readable reason of a {@link PqcVaultError}.
 *
 * - `ERR_PQC_INVALID_ARGUMENT`: an argument has the wrong type or value.
 * - `ERR_PQC_INVALID_KEY`: not a key of the expected kind, or key material that
 *   fails validation.
 * - `ERR_PQC_INVALID_CIPHERTEXT`: not a sealed message (bad magic, version,
 *   suite or length).
 * - `ERR_PQC_DECRYPTION_FAILED`: wrong key, modified message, or associated
 *   data that does not match. The cause is deliberately not distinguished.
 * - `ERR_PQC_MESSAGE_TOO_LARGE`: more than one sealed message can carry.
 * - `ERR_PQC_CONTEXT_TOO_LONG`: a signing context above 255 bytes.
 * - `ERR_PQC_UNSUPPORTED`: the operation is not available for this key type.
 * - `ERR_PQC_RANDOMNESS_UNAVAILABLE`: the system random generator failed.
 * - `ERR_PQC_INTERNAL`: an unexpected failure inside the library.
 */
export type PqcVaultErrorCode =
  | "ERR_PQC_INVALID_ARGUMENT"
  | "ERR_PQC_INVALID_KEY"
  | "ERR_PQC_INVALID_CIPHERTEXT"
  | "ERR_PQC_DECRYPTION_FAILED"
  | "ERR_PQC_MESSAGE_TOO_LARGE"
  | "ERR_PQC_CONTEXT_TOO_LONG"
  | "ERR_PQC_UNSUPPORTED"
  | "ERR_PQC_RANDOMNESS_UNAVAILABLE"
  | "ERR_PQC_INTERNAL";

/**
 * The error every pqc-vault function rejects with. Branch on `code`; the
 * `message` is a short generic sentence and never contains key or message
 * material.
 */
export class PqcVaultError extends Error {
  readonly code: PqcVaultErrorCode;

  constructor(code: PqcVaultErrorCode, message: string) {
    super(message);
    this.name = "PqcVaultError";
    this.code = code;
  }
}

// The native layer reports failures with the fixed messages of the Rust core.
// The test suite triggers every one of them and checks it maps to its code.
const CODE_BY_MESSAGE: Readonly<Record<string, PqcVaultErrorCode>> = {
  "invalid key": "ERR_PQC_INVALID_KEY",
  "invalid ciphertext format": "ERR_PQC_INVALID_CIPHERTEXT",
  "decryption failed": "ERR_PQC_DECRYPTION_FAILED",
  "message too large": "ERR_PQC_MESSAGE_TOO_LARGE",
  "context too long": "ERR_PQC_CONTEXT_TOO_LONG",
  "operation not supported for this key type": "ERR_PQC_UNSUPPORTED",
  "system randomness unavailable": "ERR_PQC_RANDOMNESS_UNAVAILABLE",
  "internal error": "ERR_PQC_INTERNAL",
};

function fromNative(error: unknown): PqcVaultError {
  const message = error instanceof Error ? error.message : "";
  const code = Object.prototype.hasOwnProperty.call(CODE_BY_MESSAGE, message)
    ? CODE_BY_MESSAGE[message]
    : undefined;
  // Anything unexpected is reported as an internal error, without passing an
  // unknown native message through.
  return code
    ? new PqcVaultError(code, message)
    : new PqcVaultError("ERR_PQC_INTERNAL", "internal error");
}

function invalidArgument(message: string): PqcVaultError {
  return new PqcVaultError("ERR_PQC_INVALID_ARGUMENT", message);
}

function bytes(name: string, value: unknown): Uint8Array {
  // `isUint8Array` also recognises arrays created in another realm (a worker,
  // a vm context), which `instanceof` does not.
  if (!types.isUint8Array(value)) {
    throw invalidArgument(`${name} must be a Uint8Array or Buffer`);
  }
  return value;
}

function optionalBytes(name: string, value: unknown): Uint8Array | undefined {
  return value === undefined ? undefined : bytes(name, value);
}

/**
 * Read an options argument. Only a plain object with known keys is accepted.
 * Anything else is a mistake (bytes passed where `{ aad }` or `{ context }` was
 * meant, a misspelt key), and ignoring it would silently drop the associated
 * data or the context the caller wanted.
 */
function options<T extends object>(
  name: string,
  value: T | undefined,
  known: readonly (keyof T & string)[],
): Partial<T> {
  // No prototype: an option is only read if the caller's own object has it.
  const read = Object.create(null) as Record<string, unknown>;
  if (value === undefined) return read as Partial<T>;
  const example = `{ ${known[0]} }`;
  if (value === null || typeof value !== "object") {
    throw invalidArgument(`${name} must be an object such as ${example}`);
  }
  if (ArrayBuffer.isView(value) || types.isAnyArrayBuffer(value)) {
    throw invalidArgument(`${name} must be an object such as ${example}, not bytes`);
  }
  // A plain object: its prototype is Object.prototype (of any realm) or null.
  const prototype = Object.getPrototypeOf(value) as object | null;
  if (prototype !== null && Object.getPrototypeOf(prototype) !== null) {
    throw invalidArgument(`${name} must be a plain object such as ${example}`);
  }
  for (const key of Object.keys(value)) {
    if (!(known as readonly string[]).includes(key)) {
      throw invalidArgument(`${name}.${key} is not an option here (known: ${known.join(", ")})`);
    }
    read[key] = (value as Record<string, unknown>)[key];
  }
  return read as Partial<T>;
}

/** Run a native call, converting whatever it rejects with. */
async function call<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (error) {
    throw fromNative(error);
  }
}

// ---- Encryption (X25519 + ML-KEM-768) ----

/** Options for {@link seal}. */
export interface SealOptions {
  /**
   * Associated data: authenticated together with the message but neither
   * encrypted nor stored in it. {@link open} must be given the same bytes.
   * Use it to tie a sealed blob to where it belongs (a record id, a tenant, a
   * field name), so a blob moved elsewhere fails to open.
   */
  aad?: BytesInput;
  /**
   * Wire format to write. `2` (default) binds the recipient public key and
   * supports `aad`. `1` is the format of pqc-vault 0.1.x: use it only while
   * readers older than 0.2.0 are still deployed. It cannot carry `aad`.
   */
  suite?: 1 | 2;
}

/** Options for {@link open}. */
export interface OpenOptions {
  /** The associated data the message was sealed with, if any. */
  aad?: BytesInput;
}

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
  const message = bytes("data", data);
  const publicKey = bytes("recipientPublicKey", recipientPublicKey);
  const { aad, suite = 2 } = options("options", sealOptions, ["aad", "suite"]);
  const associated = optionalBytes("options.aad", aad);
  if (suite !== 1 && suite !== 2) {
    throw invalidArgument("options.suite must be 1 or 2");
  }
  if (suite === 1 && associated !== undefined && associated.length > 0) {
    throw invalidArgument("options.aad needs suite 2: suite 1 cannot carry associated data");
  }
  return call(() => native.seal(message, publicKey, associated, suite === 1));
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
  const sealed = bytes("ciphertext", ciphertext);
  const secretKey = bytes("recipientSecretKey", recipientSecretKey);
  const { aad } = options("options", openOptions, ["aad"]);
  const associated = optionalBytes("options.aad", aad);
  return call(() => native.open(sealed, secretKey, associated));
}

// ---- Signatures (Ed25519 + ML-DSA-65) ----

/** Options for {@link generateSigningKeypair}. */
export interface SigningKeypairOptions {
  /**
   * `"hybrid"` (default): Ed25519 + ML-DSA-65. A signature is valid only if
   * both halves are. `"ml-dsa-65"`: ML-DSA-65 alone, the keys pqc-vault 0.1.x
   * produced; use it only for verifiers older than 0.2.0.
   */
  algorithm?: "hybrid" | "ml-dsa-65";
}

/** Options for {@link sign} and {@link verify}. */
export interface SignatureOptions {
  /**
   * What the signature is for, at most 255 bytes (for example
   * `Buffer.from("login")`). A signature only verifies under the context it
   * was made with, so it cannot be replayed for another purpose. Needs a
   * hybrid key.
   */
  context?: BytesInput;
}

/**
 * Generate a fresh signing keypair (hybrid Ed25519 + ML-DSA-65 by default).
 */
export async function generateSigningKeypair(
  keypairOptions?: SigningKeypairOptions,
): Promise<KeyPair> {
  const { algorithm = "hybrid" } = options("options", keypairOptions, ["algorithm"]);
  if (algorithm !== "hybrid" && algorithm !== "ml-dsa-65") {
    throw invalidArgument('options.algorithm must be "hybrid" or "ml-dsa-65"');
  }
  return call(() => native.generateSigningKeypair(algorithm === "ml-dsa-65"));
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
  const signed = bytes("message", message);
  const key = bytes("secretKey", secretKey);
  const { context } = options("options", signatureOptions, ["context"]);
  const purpose = optionalBytes("options.context", context);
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
  const signed = bytes("message", message);
  const candidate = bytes("signature", signature);
  const key = bytes("publicKey", publicKey);
  const { context } = options("options", signatureOptions, ["context"]);
  const purpose = optionalBytes("options.context", context);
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
