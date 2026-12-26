#!/usr/bin/env node
// Builds what the "pqc-vault/web" entry runs: compiles crates/pqc-vault-wasm
// to WebAssembly, lets wasm-bindgen write the JavaScript glue, and writes both
// into src/wasm/ as one module that tsup bundles. The module carries the
// WebAssembly binary inside (gzip, then base64), so a bundler has nothing to
// configure and there is no second file to serve.
//
//   node scripts/build-wasm.mjs [--test-hooks]
//
// Needs the Rust target (rustup target add wasm32-unknown-unknown) and the
// wasm-bindgen CLI of the exact version in Cargo.lock, on PATH or named by
// WASM_BINDGEN.

import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const packageDir = join(dirname(fileURLToPath(import.meta.url)), "..");
const root = join(packageDir, "..", "..");
const testHooks = process.argv.includes("--test-hooks");
const fail = (message) => {
  console.error(`build-wasm: ${message}`);
  process.exit(1);
};

// ---- The glue and the binary must come from the same wasm-bindgen ----

const lock = readFileSync(join(root, "Cargo.lock"), "utf8");
const locked = /name = "wasm-bindgen"\r?\nversion = "([^"]+)"/.exec(lock)?.[1];
if (!locked) fail("wasm-bindgen is not in Cargo.lock");
const cli = process.env.WASM_BINDGEN || "wasm-bindgen";
let cliVersion;
try {
  cliVersion = execFileSync(cli, ["--version"], { encoding: "utf8" }).trim().split(" ").pop();
} catch {
  fail(`the wasm-bindgen CLI was not found: cargo install wasm-bindgen-cli --version ${locked} --locked`);
}
if (cliVersion !== locked) {
  fail(`the wasm-bindgen CLI is ${cliVersion} and Cargo.lock has ${locked}: they must be the same version`);
}

// ---- Compile ----

// Its own target directory: the flags below differ from the native builds, and
// sharing one would rebuild everything on every switch. The paths of this
// machine (the registry, the checkout) are kept out of the binary.
const targetDir = join(root, "target", "wasm");
const cargoHome = process.env.CARGO_HOME || join(homedir(), ".cargo");
const rustflags = [`--remap-path-prefix=${cargoHome}=cargo`, `--remap-path-prefix=${root}=pqc-vault`];
execFileSync(
  "cargo",
  [
    "build",
    "--locked",
    "--release",
    "--package",
    "pqc-vault-wasm",
    "--target",
    "wasm32-unknown-unknown",
    ...(testHooks ? ["--features", "test-hooks"] : []),
  ],
  {
    cwd: root,
    stdio: "inherit",
    env: { ...process.env, CARGO_TARGET_DIR: targetDir, CARGO_ENCODED_RUSTFLAGS: rustflags.join("\x1f") },
  },
);

const outDir = join(targetDir, "bindgen");
rmSync(outDir, { recursive: true, force: true });
execFileSync(
  cli,
  [
    "--target",
    "web",
    "--no-typescript",
    "--out-dir",
    outDir,
    join(targetDir, "wasm32-unknown-unknown", "release", "pqc_vault_wasm.wasm"),
  ],
  { stdio: "inherit" },
);

// ---- One module out of the glue ----

// wasm-bindgen writes an ES module that keeps its instance in module state, so
// there can be only one, for good. The wrapper needs to throw an instance away
// after a trap and start another, so the same code becomes the body of a
// function: each call of createInstance() has its own state. Every edit below
// has to find exactly what it expects; a wasm-bindgen that writes its glue
// differently stops the build here instead of producing something untested.
let glue = readFileSync(join(outDir, "pqc_vault_wasm.js"), "utf8").replace(/\r\n/g, "\n");
const edit = (what, pattern, replacement, times = 1) => {
  const found = glue.match(pattern)?.length ?? 0;
  if (found !== times) fail(`the glue has ${found} of "${what}", expected ${times}`);
  glue = glue.replace(pattern, replacement);
};

const expected = [
  "generateKeypair",
  "generateSigningKeypair",
  "open",
  "publicKeyFromSecret",
  "seal",
  "sign",
  "verify",
  ...(testHooks ? ["__testPanic"] : []),
].sort();
const exported = [...glue.matchAll(/^export function (\w+)\(/gm)].map((match) => match[1]).sort();
if (exported.join() !== expected.join()) {
  fail(`the glue exports ${exported.join(", ")}; expected ${expected.join(", ")}`);
}

edit("an exported function", /^export function /gm, "function ", expected.length);
edit("the export list", /^export \{ initSync, __wbg_init as default \};\n?/gm, "");
// The binary is always handed over; there is no file beside this one to fetch.
edit(
  "the default location of the binary",
  /^( *)module_or_path = new URL\('pqc_vault_wasm_bg\.wasm', import\.meta\.url\);$/gm,
  "$1throw new Error('the WebAssembly module was not given');",
);
if (/import\.meta|^export /m.test(glue)) fail("the glue still has an export or import.meta");

const wasm = readFileSync(join(outDir, "pqc_vault_wasm_bg.wasm"));
const packed = gzipSync(wasm, { level: 9 });

const srcDir = join(packageDir, "src", "wasm");
mkdirSync(srcDir, { recursive: true });
writeFileSync(
  join(srcDir, "generated.js"),
  `// Generated by scripts/build-wasm.mjs with wasm-bindgen ${locked}. Do not edit.

/** The WebAssembly binary: gzip, then base64. */
export const WASM_GZIP_BASE64 =
  "${packed.toString("base64")}";

/** The size of the binary once unpacked, in bytes. */
export const WASM_SIZE = ${wasm.length};

/** A set of bindings with a state of its own; \`init\` gives it its instance. */
export function createInstance() {
${glue
  .split("\n")
  .map((line) => (line ? `  ${line}` : line))
  .join("\n")}
  return { init: __wbg_init, ${expected.join(", ")} };
}
`,
);
writeFileSync(
  join(srcDir, "generated.d.ts"),
  `// Generated by scripts/build-wasm.mjs. Do not edit.

export declare const WASM_GZIP_BASE64: string;
export declare const WASM_SIZE: number;

// What the glue makes with \`new Uint8Array(...)\`: bytes over an ArrayBuffer of
// their own (see Bytes in src/shared.ts).
type Bytes = ReturnType<Uint8Array["slice"]>;

export interface Instance {
  init(input: { module_or_path: WebAssembly.Module }): Promise<unknown>;
  generateKeypair(): [Bytes, Bytes];
  generateSigningKeypair(mlDsaOnly: boolean): [Bytes, Bytes];
  seal(data: Uint8Array, recipientPublicKey: Uint8Array, aad: Uint8Array, legacyV1: boolean): Bytes;
  open(ciphertext: Uint8Array, recipientSecretKey: Uint8Array, aad: Uint8Array): Bytes;
  sign(message: Uint8Array, secretKey: Uint8Array, context: Uint8Array): Bytes;
  verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array, context: Uint8Array): boolean;
  publicKeyFromSecret(secretKey: Uint8Array): Bytes;
  /** Only in a build with the test hooks. */
  __testPanic?(): void;
}

export declare function createInstance(): Instance;
`,
);

const kb = (bytes) => `${(bytes / 1024).toFixed(0)} KB`;
console.log(
  `build-wasm: ${kb(wasm.length)} of WebAssembly, ${kb(packed.length)} gzipped, ` +
    `${kb(Math.ceil(packed.length / 3) * 4)} inside the module${testHooks ? " (with the test hooks)" : ""}`,
);
