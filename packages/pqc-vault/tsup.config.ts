import { readFileSync } from "node:fs";

import { defineConfig } from "tsup";

// Whether scripts/build-wasm.mjs compiled the binary with the test hooks.
const testHooks = readFileSync("src/wasm/generated.js", "utf8").includes("__testPanic");

const formats = {
  format: ["esm", "cjs"] as ("esm" | "cjs")[],
  outExtension({ format }: { format: string }) {
    return { js: format === "esm" ? ".mjs" : ".cjs" };
  },
};

const web = {
  sourcemap: false,
  splitting: false,
  platform: "neutral" as const,
  // Browser types and no Node ones: this entry must not lean on Node.
  tsconfig: "tsconfig.web.json",
};

export default defineConfig([
  // The Node.js entry, and what a browser bundler gets under the same name.
  {
    entry: ["src/index.ts", "src/browser.ts"],
    ...formats,
    dts: { entry: ["src/index.ts"] },
    clean: true,
    sourcemap: true,
    // Each file stands alone: no shared chunk with a generated name.
    splitting: false,
    // The native loader is shipped beside dist/ and required at runtime; never
    // bundle it (its relative require of the .node must stay intact).
    external: ["../binding.js"],
  },
  // The WebAssembly entry. It carries the binary inside, so it has no source
  // map: one would hold a second copy of the binary.
  {
    entry: ["src/web.ts"],
    ...formats,
    ...web,
    dts: true,
  },
  // The same with a function that makes it panic, for the tests only.
  ...(testHooks ? [{ entry: ["src/web.hooks.ts"], format: ["esm" as const], outExtension: formats.outExtension, ...web }] : []),
]);
