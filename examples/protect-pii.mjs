// Example: protect a customer PII record against "harvest now, decrypt later".
//
// In a real project this import is simply:
//   import { generateKeypair, seal, open } from "pqc-vault";
// Here we import the locally-built package so the example runs from the repo.
import {
  generateKeypair,
  seal,
  open,
  generateSigningKeypair,
  sign,
  verify,
} from "../packages/pqc-vault/dist/index.mjs";

const enc = (obj) => Buffer.from(JSON.stringify(obj), "utf8");
const dec = (buf) => JSON.parse(Buffer.from(buf).toString("utf8"));

// 1. The recipient (e.g. your vault service) holds a long-term hybrid keypair.
const recipient = await generateKeypair();

// 2. A customer record with sensitive PII.
const customer = {
  id: "cust_8472",
  name: "Ada Lovelace",
  dni: "12345678Z",
  iban: "ES9121000418450200051332",
  balanceEUR: 42_000.5,
};

// 3. Seal it, bound to the record it belongs to. The ciphertext is safe to
//    store: a recording made today stays protected by ML-KEM-768 even if X25519
//    falls to a quantum computer (X25519 + ML-KEM-768 hybrid).
const aad = Buffer.from(`customer:${customer.id}/profile`);
const sealed = await seal(enc(customer), recipient.publicKey, { aad });
console.log(`Sealed ${sealed.length} bytes (versioned PQCV header).`);

// 4. Only the holder of the secret key can open it, and only in its own place.
const recovered = dec(await open(sealed, recipient.secretKey, { aad }));
console.log("Recovered IBAN:", recovered.iban);
try {
  await open(sealed, recipient.secretKey, { aad: Buffer.from("customer:cust_0001/profile") });
  console.error("FAIL: blob opened under another record");
  process.exit(1);
} catch (e) {
  console.log(`Blob moved to another record rejected (${e.code}).`);
}

// 5. Tampering is detected (AES-256-GCM tag + header bound as AAD).
const tampered = Buffer.from(sealed);
tampered[tampered.length - 1] ^= 0x01;
try {
  await open(tampered, recipient.secretKey, { aad });
  console.error("FAIL: tampered ciphertext opened");
  process.exit(1);
} catch (e) {
  console.log(`Tampered ciphertext rejected (${e.code}).`);
}

// 6. Hybrid signatures (Ed25519 + ML-DSA-65): prove integrity/authenticity of,
//    e.g., a transaction order. The context names what the signature is for.
const signer = await generateSigningKeypair();
const context = Buffer.from("transfer/v1");
const order = enc({ from: "cust_8472", toIban: "DE89...", amountEUR: 1000 });
const signature = await sign(order, signer.secretKey, { context });
console.log(
  "Signature valid:",
  await verify(order, signature, signer.publicKey, { context }),
);

// A modified order no longer verifies.
const forged = enc({ from: "cust_8472", toIban: "DE89...", amountEUR: 9999 });
console.log(
  "Forged order valid:",
  await verify(forged, signature, signer.publicKey, { context }),
);

// Nor does the same signature presented for another purpose.
console.log(
  "Valid as a login proof:",
  await verify(order, signature, signer.publicKey, { context: Buffer.from("login") }),
);
