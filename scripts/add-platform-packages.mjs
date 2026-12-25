#!/usr/bin/env node
// Writes the platform packages (npm/*) into the optionalDependencies of the npm
// package, pinned to its own version. The release workflow runs this right
// before publishing the main package.
//
// They are not committed: a version that is not on the registry yet cannot be
// locked, and `npm ci` (npm 11 and newer) refuses a lockfile that lacks them.
//
//   node scripts/add-platform-packages.mjs

import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const pkgDir = join(dirname(fileURLToPath(import.meta.url)), "..", "packages", "pqc-vault");
const pkgPath = join(pkgDir, "package.json");
const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));

const names = readdirSync(join(pkgDir, "npm"), { withFileTypes: true })
  .filter((entry) => entry.isDirectory())
  .map((entry) => JSON.parse(readFileSync(join(pkgDir, "npm", entry.name, "package.json"), "utf8")))
  .map((platform) => {
    if (platform.version !== pkg.version) {
      throw new Error(`${platform.name} is ${platform.version}, expected ${pkg.version}`);
    }
    return platform.name;
  })
  .sort();

const targets = pkg.napi?.targets?.length ?? 0;
if (names.length === 0 || names.length !== targets) {
  throw new Error(`${names.length} platform packages for ${targets} napi targets`);
}

pkg.optionalDependencies = Object.fromEntries(names.map((name) => [name, pkg.version]));
writeFileSync(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`);
console.log(`optionalDependencies: ${names.length} platform packages at ${pkg.version}`);
for (const name of names) console.log(`  ${name}`);
