#!/usr/bin/env node
// Checks that everything that carries a version carries the same one: the Cargo
// workspace, the npm package, its lockfile and every platform package. With an
// argument (a tag such as `v0.2.0`), that version must match too.
//
// The platform packages are not committed as optionalDependencies (the release
// adds them with add-platform-packages.mjs). If they are there, they must be
// the complete set at the right version.
//
//   node scripts/check-versions.mjs [tag]

import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const pkgDir = join(root, "packages", "pqc-vault");
const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));

const found = [];
const add = (where, version) => found.push({ where, version });

const cargo = readFileSync(join(root, "Cargo.toml"), "utf8");
const workspace = cargo.split(/^\[workspace\.package\]\s*$/m)[1] ?? "";
add("Cargo.toml [workspace.package]", /^version\s*=\s*"([^"]+)"/m.exec(workspace)?.[1]);

const lock = readFileSync(join(root, "Cargo.lock"), "utf8");
for (const name of ["pqc-vault", "pqc-vault-napi", "pqc-vault-py", "pqc-vault-jni", "pqc-vault-wasm"]) {
  const entry = new RegExp(`name = "${name}"\\r?\\nversion = "([^"]+)"`).exec(lock);
  add(`Cargo.lock ${name}`, entry?.[1]);
}

// The Java package: its own version is the first <version> of the pom.
const pom = readFileSync(join(root, "packages", "pqc-vault-java", "pom.xml"), "utf8");
add("packages/pqc-vault-java/pom.xml", /<artifactId>pqc-vault<\/artifactId>\s*<version>([^<]+)<\/version>/.exec(pom)?.[1]);

// The dependency snippets of its README name the version too.
const javaReadme = readFileSync(join(root, "packages", "pqc-vault-java", "README.md"), "utf8");
add("packages/pqc-vault-java/README.md (Maven)", /<artifactId>pqc-vault<\/artifactId>\s*<version>([^<]+)<\/version>/.exec(javaReadme)?.[1]);
add("packages/pqc-vault-java/README.md (Gradle)", /io\.github\.cjmont:pqc-vault:([^"]+)"/.exec(javaReadme)?.[1]);

// The root README shows the same snippets, in English and in Spanish.
const rootReadme = readFileSync(join(root, "README.md"), "utf8");
// The sample project of the Spring Boot tutorial depends on this version.
const samplePom = readFileSync(join(root, "examples", "spring-boot", "pom.xml"), "utf8");
add("examples/spring-boot/pom.xml", /<pqc-vault\.version>([^<]+)<\/pqc-vault\.version>/.exec(samplePom)?.[1]);

// So do the sample projects of the React, Next.js and Angular tutorials.
for (const sample of ["react", "nextjs", "angular"]) {
  add(`examples/${sample}/package.json`, readJson(join(root, "examples", sample, "package.json")).dependencies?.["pqc-vault"]);
}

const rootMaven = [...rootReadme.matchAll(/<artifactId>pqc-vault<\/artifactId>\s*<version>([^<]+)<\/version>/g)];
const rootGradle = [...rootReadme.matchAll(/io\.github\.cjmont:pqc-vault:([^"]+)"/g)];
if (rootMaven.length === 0) add("README.md (Maven)", undefined);
if (rootGradle.length === 0) add("README.md (Gradle)", undefined);
rootMaven.forEach((match, i) => add(`README.md (Maven, ${i + 1})`, match[1]));
rootGradle.forEach((match, i) => add(`README.md (Gradle, ${i + 1})`, match[1]));

const pkg = readJson(join(pkgDir, "package.json"));
add("packages/pqc-vault/package.json", pkg.version);

const npmLock = readJson(join(pkgDir, "package-lock.json"));
add("package-lock.json", npmLock.version);
add('package-lock.json packages[""]', npmLock.packages?.[""]?.version);

const platformDirs = readdirSync(join(pkgDir, "npm"), { withFileTypes: true })
  .filter((entry) => entry.isDirectory())
  .map((entry) => entry.name)
  .sort();
const platformNames = [];
for (const dir of platformDirs) {
  const platform = readJson(join(pkgDir, "npm", dir, "package.json"));
  platformNames.push(platform.name);
  add(`npm/${dir}/package.json`, platform.version);
}

const problems = [];
const optional = pkg.optionalDependencies ?? {};
if (Object.keys(optional).length > 0) {
  for (const name of platformNames) {
    if (!(name in optional)) problems.push(`${name} is not in optionalDependencies`);
  }
  for (const [name, version] of Object.entries(optional)) {
    if (!platformNames.includes(name)) problems.push(`${name} has no directory under npm/`);
    add(`optionalDependencies ${name}`, version);
  }
}
const lockedOptional = npmLock.packages?.[""]?.optionalDependencies ?? {};
for (const name of Object.keys(lockedOptional)) {
  if (platformNames.includes(name)) {
    problems.push(`${name} is in package-lock.json: platform packages are not locked`);
  }
}
if (platformDirs.length !== (pkg.napi?.targets ?? []).length) {
  problems.push(
    `${platformDirs.length} platform packages for ${pkg.napi?.targets?.length} napi targets`,
  );
}

const tag = process.argv[2];
if (tag !== undefined) add(`tag ${tag}`, tag.replace(/^v/, ""));

const expected = pkg.version;
for (const { where, version } of found) {
  if (version !== expected) problems.push(`${where}: ${version ?? "not found"} (expected ${expected})`);
}

if (problems.length > 0) {
  console.error("Version check failed:");
  for (const problem of problems) console.error(`  - ${problem}`);
  process.exit(1);
}
console.log(`ok: ${found.length} places agree on ${expected}`);
