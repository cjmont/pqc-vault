import { PqcVaultError } from "pqc-vault";

import { openMessage, receiptFor } from "@/lib/vault-server";

const MAX_BODY = 64 * 1024;

export async function POST(request: Request) {
  const sealed = new Uint8Array(await request.arrayBuffer());
  if (sealed.length > MAX_BODY) return new Response(null, { status: 413 });

  let message: string;
  try {
    message = await openMessage(sealed);
  } catch (error) {
    // Not sealed to this server, changed on the way, or sealed for something
    // else. The reason is not told apart, and it is not echoed back.
    if (error instanceof PqcVaultError) return new Response(null, { status: 400 });
    throw error;
  }

  // A real application stores or forwards the message here. The sample only
  // says that it could read it, and never logs what it says.
  console.log(`opened a message of ${Buffer.byteLength(message)} bytes`);

  return new Response(new Uint8Array(await receiptFor(sealed)), {
    headers: { "Content-Type": "application/octet-stream" },
  });
}
