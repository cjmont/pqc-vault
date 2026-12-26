// Everything the browser does with pqc-vault. Client Components call these
// two functions and never touch a key.
//
// The import is "pqc-vault/web": WebAssembly, the same in the browser and in
// the server render of a Client Component. "pqc-vault" is the native build and
// belongs to lib/vault-server.ts.
import type { Bytes } from "pqc-vault/web";

import { PURPOSE, RECEIPT } from "./purposes";

// Public keys. Next.js writes NEXT_PUBLIC_ values into the bundle at build
// time, so the page trusts them exactly as much as it trusts its own code.
const VAULT_PUBLIC_KEY = fromBase64(process.env.NEXT_PUBLIC_VAULT_PUBLIC_KEY ?? "");
const RECEIPT_PUBLIC_KEY = fromBase64(process.env.NEXT_PUBLIC_RECEIPT_PUBLIC_KEY ?? "");

// Loaded on first use: the WebAssembly stays out of the first load.
const vault = () => import("pqc-vault/web");

function fromBase64(text: string): Uint8Array {
  return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}

/** Encrypts `message` so that only the server can read it. */
export async function sealForServer(message: string): Promise<Bytes> {
  const { seal } = await vault();
  return seal(new TextEncoder().encode(message), VAULT_PUBLIC_KEY, { aad: PURPOSE });
}

/** Whether `receipt` is the server's signature over exactly these sealed bytes. */
export async function isReceiptFor(sealed: Uint8Array, receipt: Uint8Array): Promise<boolean> {
  const { verify } = await vault();
  return verify(sealed, receipt, RECEIPT_PUBLIC_KEY, { context: RECEIPT });
}
