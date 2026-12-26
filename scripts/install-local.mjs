#!/usr/bin/env node
// Installs the pqc-vault of this checkout into a sample project, so the
// samples are built and tested against the code beside them and not against
// the last release.
//
//   node scripts/install-local.mjs examples/react
//
// Packs packages/pqc-vault exactly as `npm publish` would (it has to be built:
// npm run build), installs the tarball without touching the package.json of
// the sample, and puts the native addon of this machine beside it: the
// platform packages that carry it only exist once a release is published.

import { execSync } from "node:child_process";
import { copyFileSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const packageDir = join(root, "packages", "pqc-vault");
const target = resolve(process.argv[2] ?? "");
if (!process.argv[2]) {
  console.error("usage: node scripts/install-local.mjs <directory of a sample project>");
  process.exit(1);
}

// npm is a script on Windows, so it runs through the shell: one quoted line.
const npm = (args, cwd) =>
  execSync(["npm", ...args.map((arg) => JSON.stringify(arg))].join(" "), {
    cwd,
    stdio: ["ignore", "pipe", "inherit"],
    encoding: "utf8",
  });

const dir = mkdtempSync(join(tmpdir(), "pqc-vault-pack-"));
try {
  const [{ filename }] = JSON.parse(npm(["pack", "--json", "--pack-destination", dir], packageDir));
  npm(["install", "--no-save", "--no-audit", "--no-fund", join(dir, filename)], target);
} finally {
  rmSync(dir, { recursive: true, force: true });
}

const addons = readdirSync(packageDir).filter((name) => name.endsWith(".node"));
if (addons.length === 0) {
  console.error("no native addon in packages/pqc-vault: run `npm run build:rust` there first");
  process.exit(1);
}
for (const name of addons) copyFileSync(join(packageDir, name), join(target, "node_modules", "pqc-vault", name));
console.log(`ok: pqc-vault of this checkout installed in ${target} (${addons.join(", ")})`);
