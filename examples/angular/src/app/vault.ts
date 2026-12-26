import { HttpClient } from "@angular/common/http";
import { Service, inject } from "@angular/core";
import { firstValueFrom } from "rxjs";

import { RECEIPT_PUBLIC_KEY, VAULT_PUBLIC_KEY } from "./keys";

const encoder = new TextEncoder();

// What this sealed message is for. The server opens with the same bytes, so a
// message sealed for this form cannot be replayed into another endpoint.
const PURPOSE = encoder.encode("example/contact-form/v1");
// What the server signs its receipts for.
const RECEIPT = encoder.encode("example/receipt/v1");

function fromBase64(text: string): Uint8Array {
  return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}

/**
 * Everything the page does with pqc-vault. Components inject this service and
 * never touch a key.
 */
@Service()
export class Vault {
  private readonly http = inject(HttpClient);

  // Public keys, compiled into the bundle: the page trusts them exactly as
  // much as it trusts its own code.
  private readonly vaultKey = fromBase64(VAULT_PUBLIC_KEY);
  private readonly receiptKey = fromBase64(RECEIPT_PUBLIC_KEY);

  // Loaded on first use: the WebAssembly becomes a chunk of its own and stays
  // out of the initial bundle, and of its size budget.
  private readonly library = () => import("pqc-vault/web");

  /**
   * Encrypts `message` to the server, sends it and checks the receipt.
   * Resolves to the number of bytes that travelled; rejects if the server
   * refused the message or its receipt is not valid.
   */
  async send(message: string): Promise<number> {
    const { seal, verify } = await this.library();

    const sealed = await seal(encoder.encode(message), this.vaultKey, { aad: PURPOSE });
    const receipt = await firstValueFrom(
      this.http.post("/api/messages", sealed.buffer, {
        headers: { "Content-Type": "application/octet-stream" },
        responseType: "arraybuffer",
      }),
    );

    // The answer is a signature over what was sent. Checking it against the
    // key in the bundle tells this page that the holder of the signing key
    // received these exact bytes, whatever relayed them.
    const valid = await verify(sealed, new Uint8Array(receipt), this.receiptKey, { context: RECEIPT });
    if (!valid) throw new Error("the receipt is not valid");
    return sealed.length;
  }
}
