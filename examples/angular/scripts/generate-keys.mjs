// Writes the keys of this copy of the sample. Run it once.
//
// src/app/keys.ts gets the two public keys: it is compiled into the bundle,
// which is where public keys belong. .env gets the two secret keys: only
// server.mjs reads it, and nothing under src/ ever imports it.
import { existsSync, writeFileSync } from "node:fs";

import { generateKeypair, generateSigningKeypair } from "pqc-vault";

if (existsSync(".env")) {
  console.error(".env already exists: delete it to make new keys (what was sealed to the old ones stays sealed)");
  process.exit(1);
}

const vault = await generateKeypair();
const receipt = await generateSigningKeypair();

writeFileSync(
  "src/app/keys.ts",
  [
    "// Written by scripts/generate-keys.mjs. Public keys, base64.",
    `export const VAULT_PUBLIC_KEY = "${vault.publicKey.toString("base64")}";`,
    `export const RECEIPT_PUBLIC_KEY = "${receipt.publicKey.toString("base64")}";`,
    "",
  ].join("\n"),
);
writeFileSync(
  ".env",
  [
    `VAULT_SECRET_KEY=${vault.secretKey.toString("base64")}`,
    `RECEIPT_SECRET_KEY=${receipt.secretKey.toString("base64")}`,
    "",
  ].join("\n"),
  { mode: 0o600 },
);
console.log("wrote src/app/keys.ts (two public keys for the page) and .env (two secret keys for the server)");
