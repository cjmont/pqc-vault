// Writes .env with the keys of this copy of the sample. Run it once.
//
// The two VITE_ values are public keys: Vite puts them in the bundle, which is
// where they belong. The other two are secret keys: only server.mjs reads
// them, and Vite never exposes a variable without the VITE_ prefix.
import { existsSync, writeFileSync } from "node:fs";

import { generateKeypair, generateSigningKeypair } from "pqc-vault";

if (existsSync(".env")) {
  console.error(".env already exists: delete it to make new keys (what was sealed to the old ones stays sealed)");
  process.exit(1);
}

const vault = await generateKeypair();
const receipt = await generateSigningKeypair();

writeFileSync(
  ".env",
  [
    `VITE_VAULT_PUBLIC_KEY=${vault.publicKey.toString("base64")}`,
    `VITE_RECEIPT_PUBLIC_KEY=${receipt.publicKey.toString("base64")}`,
    `VAULT_SECRET_KEY=${vault.secretKey.toString("base64")}`,
    `RECEIPT_SECRET_KEY=${receipt.secretKey.toString("base64")}`,
    "",
  ].join("\n"),
  { mode: 0o600 },
);
console.log("wrote .env: two public keys for the page, two secret keys for the server");
