// Everything the server does with pqc-vault. This module reads the secret
// keys, so it must never reach the browser: importing it from a Client
// Component fails the build.
import "server-only";

import { open, publicKeyFromSecret, sign } from "pqc-vault";

import { PURPOSE, RECEIPT } from "./purposes";

// No NEXT_PUBLIC_ prefix: these exist only in the server process.
const VAULT_SECRET_KEY = Buffer.from(process.env.VAULT_SECRET_KEY ?? "", "base64");
const RECEIPT_SECRET_KEY = Buffer.from(process.env.RECEIPT_SECRET_KEY ?? "", "base64");

// Checked once, on first use: each secret key must be the one that pairs with
// the public key the browser bundle was built with.
const paired = Promise.all(
  [
    [VAULT_SECRET_KEY, process.env.NEXT_PUBLIC_VAULT_PUBLIC_KEY],
    [RECEIPT_SECRET_KEY, process.env.NEXT_PUBLIC_RECEIPT_PUBLIC_KEY],
  ].map(async ([secret, published]) => {
    const expected = (await publicKeyFromSecret(secret as Buffer)).toString("base64");
    if (expected !== published) throw new Error("a secret key does not pair with its public key");
  }),
);

/** Opens what the form sealed. Rejects if it was not sealed to this server, for this form. */
export async function openMessage(sealed: Uint8Array): Promise<string> {
  await paired;
  return (await open(sealed, VAULT_SECRET_KEY, { aad: PURPOSE })).toString("utf8");
}

/** A signature that says: this server received exactly these sealed bytes. */
export async function receiptFor(sealed: Uint8Array): Promise<Buffer> {
  await paired;
  return sign(sealed, RECEIPT_SECRET_KEY, { context: RECEIPT });
}
