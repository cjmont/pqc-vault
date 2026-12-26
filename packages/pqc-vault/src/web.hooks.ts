/**
 * "pqc-vault/web" plus a function that makes the WebAssembly instance panic.
 * Built only when the binary was compiled with the test hooks (tsup.config.ts
 * looks at the generated module), for the tests. A published package has
 * neither this file nor the function inside its binary.
 */

import { call } from "./wasm-runtime.js";

export * from "./web.js";

export async function __testPanic(): Promise<void> {
  return call((wasm) => {
    if (!wasm.__testPanic) throw new Error("this build has no test hooks");
    wasm.__testPanic();
  });
}
