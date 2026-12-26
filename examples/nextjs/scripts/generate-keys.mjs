// Writes .env.local with the keys of this copy of the sample. Run it once.
//
// The two NEXT_PUBLIC_ values are public keys: Next.js puts them in the
// browser bundle, which is where they belong. The other two are secret keys:
// without the prefix a variable exists only on the server.
import { existsSync, writeFileSync } from "node:fs";

import { generateKeypair, generateSigningKeypair } from "pqc-vault";

if (existsSync(".env.local")) {
  console.error(".env.local already exists: delete it to make new keys (what was sealed to the old ones stays sealed)");
  process.exit(1);
}

const vault = await generateKeypair();
const receipt = await generateSigningKeypair();

writeFileSync(
  ".env.local",
  [
    `NEXT_PUBLIC_VAULT_PUBLIC_KEY=${vault.publicKey.toString("base64")}`,
    `NEXT_PUBLIC_RECEIPT_PUBLIC_KEY=${receipt.publicKey.toString("base64")}`,
    `VAULT_SECRET_KEY=${vault.secretKey.toString("base64")}`,
    `RECEIPT_SECRET_KEY=${receipt.secretKey.toString("base64")}`,
    "",
  ].join("\n"),
  { mode: 0o600 },
);
console.log("wrote .env.local: two public keys for the browser, two secret keys for the server");
