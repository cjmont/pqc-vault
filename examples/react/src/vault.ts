// Everything the page does with pqc-vault, in one module. The components call
// these two functions and never touch a key.

import type { Bytes } from "pqc-vault/web";

const encoder = new TextEncoder();

// What this sealed message is for. The server opens with the same bytes, so a
// message sealed for this form cannot be replayed into another endpoint.
const PURPOSE = encoder.encode("example/contact-form/v1");
// What the server signs its receipts for.
const RECEIPT = encoder.encode("example/receipt/v1");

// Public keys travel with the bundle: the page trusts them exactly as much as
// it trusts its own code. They are public, so there is nothing to hide.
const VAULT_PUBLIC_KEY = fromBase64(import.meta.env.VITE_VAULT_PUBLIC_KEY);
const RECEIPT_PUBLIC_KEY = fromBase64(import.meta.env.VITE_RECEIPT_PUBLIC_KEY);

// Loaded on first use: the WebAssembly stays out of the first paint.
const vault = () => import("pqc-vault/web");

function fromBase64(text: string): Uint8Array {
  return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}

/** Encrypts `message` so that only the server can read it. */
export async function sealForServer(message: string): Promise<Bytes> {
  const { seal } = await vault();
  return seal(encoder.encode(message), VAULT_PUBLIC_KEY, { aad: PURPOSE });
}

/** Whether `receipt` is the server's signature over exactly these sealed bytes. */
export async function isReceiptFor(sealed: Uint8Array, receipt: Uint8Array): Promise<boolean> {
  const { verify } = await vault();
  return verify(sealed, receipt, RECEIPT_PUBLIC_KEY, { context: RECEIPT });
}
