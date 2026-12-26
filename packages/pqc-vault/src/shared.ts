/**
 * What the Node.js entry ("pqc-vault") and the WebAssembly entry
 * ("pqc-vault/web") have in common: the error type, the option types and the
 * argument checks. The two entries differ only in what runs the cryptography
 * and in the byte type they resolve to.
 */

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
 * - `ERR_PQC_UNSUPPORTED`: the operation is not available for this key type,
 *   or the Node.js entry was loaded in a browser (use `pqc-vault/web` there).
 * - `ERR_PQC_RANDOMNESS_UNAVAILABLE`: the system random generator failed.
 * - `ERR_PQC_WASM_UNAVAILABLE`: only from `pqc-vault/web`: WebAssembly could
 *   not be started, for example because a Content-Security-Policy forbids it.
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
  | "ERR_PQC_WASM_UNAVAILABLE"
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

/** Accepts any `Uint8Array`; a Node `Buffer` is one. */
export type BytesInput = Uint8Array;

/**
 * What `pqc-vault/web` resolves to: a `Uint8Array` over an `ArrayBuffer` of
 * its own, never over shared memory. TypeScript 5.7 and later tell the two
 * apart and take only this kind as the body of a `fetch` or the content of a
 * `Blob`. Written as the result of `slice` so that it is
 * `Uint8Array<ArrayBuffer>` there and plain `Uint8Array` for earlier
 * versions, where the type takes no parameter.
 */
export type Bytes = ReturnType<Uint8Array["slice"]>;

/** Options for `seal`. */
export interface SealOptions {
  /**
   * Associated data: authenticated together with the message but neither
   * encrypted nor stored in it. `open` must be given the same bytes.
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

/** Options for `open`. */
export interface OpenOptions {
  /** The associated data the message was sealed with, if any. */
  aad?: BytesInput;
}

/** Options for `generateSigningKeypair`. */
export interface SigningKeypairOptions {
  /**
   * `"hybrid"` (default): Ed25519 + ML-DSA-65. A signature is valid only if
   * both halves are. `"ml-dsa-65"`: ML-DSA-65 alone, the keys pqc-vault 0.1.x
   * produced; use it only for verifiers older than 0.2.0.
   */
  algorithm?: "hybrid" | "ml-dsa-65";
}

/** Options for `sign` and `verify`. */
export interface SignatureOptions {
  /**
   * What the signature is for, at most 255 bytes (for example the bytes of
   * `"login"`). A signature only verifies under the context it was made with,
   * so it cannot be replayed for another purpose. Needs a hybrid key.
   */
  context?: BytesInput;
}

// The Rust core reports failures with fixed messages. The test suites trigger
// every one of them and check that it maps to its code.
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

/**
 * The error of the core that `error` carries, or `undefined` if it is
 * something else (a panic, a trap, anything unexpected).
 */
export function coreError(error: unknown): PqcVaultError | undefined {
  const message = error instanceof Error ? error.message : "";
  return Object.prototype.hasOwnProperty.call(CODE_BY_MESSAGE, message)
    ? new PqcVaultError(CODE_BY_MESSAGE[message], message)
    : undefined;
}

/** What anything unexpected is reported as: no unknown message passes through. */
export function internalError(): PqcVaultError {
  return new PqcVaultError("ERR_PQC_INTERNAL", "internal error");
}

export function invalidArgument(message: string): PqcVaultError {
  return new PqcVaultError("ERR_PQC_INVALID_ARGUMENT", message);
}

/** How an entry recognises bytes, in its own environment. */
export interface TypeChecks {
  /** A `Uint8Array`, also one created in another realm (a worker, an iframe, a vm context). */
  isUint8Array(value: unknown): value is Uint8Array;
  /** An `ArrayBuffer` or a `SharedArrayBuffer`, of any realm. */
  isAnyArrayBuffer(value: unknown): boolean;
  /** How the entry names its byte type in messages. */
  bytesName: string;
}

/** The argument checks, the same for every entry. */
export function checks({ isUint8Array, isAnyArrayBuffer, bytesName }: TypeChecks) {
  function bytes(name: string, value: unknown): Uint8Array {
    if (!isUint8Array(value)) {
      throw invalidArgument(`${name} must be a ${bytesName}`);
    }
    return value;
  }

  function optionalBytes(name: string, value: unknown): Uint8Array | undefined {
    return value === undefined ? undefined : bytes(name, value);
  }

  /**
   * Read an options argument. Only a plain object with known keys is accepted.
   * Anything else is a mistake (bytes passed where `{ aad }` or `{ context }`
   * was meant, a misspelt key), and ignoring it would silently drop the
   * associated data or the context the caller wanted.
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
    if (ArrayBuffer.isView(value) || isAnyArrayBuffer(value)) {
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

  /** The arguments of `seal`, checked. */
  function sealArguments(data: unknown, recipientPublicKey: unknown, sealOptions: SealOptions | undefined) {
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
    return { message, publicKey, associated, legacyV1: suite === 1 };
  }

  /** The arguments of `open`, checked. */
  function openArguments(ciphertext: unknown, recipientSecretKey: unknown, openOptions: OpenOptions | undefined) {
    const sealed = bytes("ciphertext", ciphertext);
    const secretKey = bytes("recipientSecretKey", recipientSecretKey);
    const { aad } = options("options", openOptions, ["aad"]);
    return { sealed, secretKey, associated: optionalBytes("options.aad", aad) };
  }

  /** The argument of `generateSigningKeypair`, checked: is it ML-DSA-65 alone? */
  function mlDsaOnly(keypairOptions: SigningKeypairOptions | undefined): boolean {
    const { algorithm = "hybrid" } = options("options", keypairOptions, ["algorithm"]);
    if (algorithm !== "hybrid" && algorithm !== "ml-dsa-65") {
      throw invalidArgument('options.algorithm must be "hybrid" or "ml-dsa-65"');
    }
    return algorithm === "ml-dsa-65";
  }

  /** The arguments of `sign`, checked. */
  function signArguments(message: unknown, secretKey: unknown, signatureOptions: SignatureOptions | undefined) {
    const signed = bytes("message", message);
    const key = bytes("secretKey", secretKey);
    const { context } = options("options", signatureOptions, ["context"]);
    return { signed, key, purpose: optionalBytes("options.context", context) };
  }

  /** The arguments of `verify`, checked. */
  function verifyArguments(
    message: unknown,
    signature: unknown,
    publicKey: unknown,
    signatureOptions: SignatureOptions | undefined,
  ) {
    const signed = bytes("message", message);
    const candidate = bytes("signature", signature);
    const key = bytes("publicKey", publicKey);
    const { context } = options("options", signatureOptions, ["context"]);
    return { signed, candidate, key, purpose: optionalBytes("options.context", context) };
  }

  return { bytes, sealArguments, openArguments, mlDsaOnly, signArguments, verifyArguments };
}
