#!/usr/bin/env node
// Vendors the Project Wycheproof test vectors that tests/wycheproof.rs reads.
//
//   node scripts/vendor-wycheproof.mjs            download from GitHub at COMMIT
//   node scripts/vendor-wycheproof.mjs <dir>      read the upstream files from <dir>
//
// Each upstream file is reduced to the fields the tests use (no DER, PEM or JWK
// copies of a key) and, for AES-GCM, to the one parameter set pqc-vault uses.
// No test case of a kept parameter set is dropped. The result and its SHA-256
// go to crates/pqc-vault-core/tests/vectors/wycheproof/.

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const REPO = "C2SP/wycheproof";
const COMMIT = "cb2308fa39a7451e03405ef4796d62dc9924d82d";
const OUT = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "crates",
  "pqc-vault-core",
  "tests",
  "vectors",
  "wycheproof",
);

const pick = (test, fields) => {
  const out = { id: test.tcId };
  if (test.comment) out.comment = test.comment;
  if (test.flags?.length) out.flags = test.flags;
  for (const field of fields) if (test[field] !== undefined) out[field] = test[field];
  out.result = test.result;
  return out;
};
const flat = (fields) => (file) =>
  file.testGroups.flatMap((group) => group.tests.map((test) => pick(test, fields)));

// upstream file -> [vendored file, reduce]
const FILES = {
  "x25519_test.json": ["x25519.json", flat(["private", "public", "shared"])],
  "ed25519_test.json": [
    "ed25519.json",
    (file) =>
      file.testGroups.map((group) => ({
        pk: group.publicKey.pk,
        tests: group.tests.map((test) => pick(test, ["msg", "sig"])),
      })),
  ],
  "aes_gcm_test.json": [
    "aes-256-gcm.json",
    (file) =>
      file.testGroups
        .filter((group) => group.keySize === 256 && group.ivSize === 96 && group.tagSize === 128)
        .flatMap((group) =>
          group.tests.map((test) => pick(test, ["key", "iv", "aad", "msg", "ct", "tag"])),
        ),
  ],
  "hkdf_sha256_test.json": ["hkdf-sha256.json", flat(["ikm", "salt", "info", "size", "okm"])],
  "mlkem_768_test.json": ["ml-kem-768-decaps.json", flat(["seed", "ek", "c", "K"])],
  "mlkem_768_encaps_test.json": ["ml-kem-768-encaps.json", flat(["ek", "m", "c", "K"])],
  "mlkem_768_semi_expanded_decaps_test.json": [
    "ml-kem-768-decaps-validation.json",
    flat(["dk", "ek", "c", "K"]),
  ],
  "mldsa_65_verify_test.json": [
    "ml-dsa-65-verify.json",
    (file) =>
      file.testGroups.map((group) => ({
        pk: group.publicKey,
        tests: group.tests.map((test) => pick(test, ["msg", "ctx", "sig"])),
      })),
  ],
  "mldsa_65_sign_seed_test.json": [
    "ml-dsa-65-sign.json",
    (file) =>
      file.testGroups.map((group) => ({
        seed: group.privateSeed,
        pk: group.publicKey,
        tests: group.tests.map((test) => pick(test, ["msg", "ctx", "rnd", "mu", "sig"])),
      })),
  ],
};

async function upstream(name, dir) {
  if (dir) return readFileSync(join(dir, name), "utf8");
  const url = `https://raw.githubusercontent.com/${REPO}/${COMMIT}/testvectors_v1/${name}`;
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
  return response.text();
}

const countTests = (entries) =>
  entries.reduce((sum, entry) => sum + (Array.isArray(entry.tests) ? entry.tests.length : 1), 0);

const dir = process.argv[2];
mkdirSync(OUT, { recursive: true });
const manifest = {
  source: `${REPO} testvectors_v1`,
  commit: COMMIT,
  license: "Apache-2.0 (see LICENSE in this directory)",
  note:
    "Reduced by scripts/vendor-wycheproof.mjs to the fields the tests read. AES-GCM is " +
    "limited to 256-bit keys with a 96-bit nonce and a 128-bit tag; every other file keeps " +
    "all of its test cases.",
  files: {},
};
for (const [name, [vendored, reduce]] of Object.entries(FILES)) {
  const text = await upstream(name, dir);
  const entries = reduce(JSON.parse(text));
  // One entry per line: readable diffs, and LF only (see .gitattributes).
  const body = `[\n${entries.map((entry) => JSON.stringify(entry)).join(",\n")}\n]\n`;
  writeFileSync(join(OUT, vendored), body);
  manifest.files[vendored] = {
    upstream: name,
    upstreamSha256: createHash("sha256").update(text).digest("hex"),
    count: countTests(entries),
    sha256: createHash("sha256").update(body).digest("hex"),
  };
  console.log(`${vendored}: ${manifest.files[vendored].count} tests`);
}
writeFileSync(join(OUT, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
