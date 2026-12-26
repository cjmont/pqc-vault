/**
 * Starts the WebAssembly module of the "pqc-vault/web" entry and runs the
 * operations of the core on it.
 */

import { PqcVaultError, coreError, internalError } from "./shared.js";
import { type Instance, WASM_GZIP_BASE64, WASM_SIZE, createInstance } from "./wasm/generated.js";

function wasmUnavailable(): PqcVaultError {
  return new PqcVaultError(
    "ERR_PQC_WASM_UNAVAILABLE",
    "WebAssembly could not be started: a Content-Security-Policy needs 'wasm-unsafe-eval' in script-src, " +
      "and the browser needs WebAssembly and DecompressionStream",
  );
}

/** The binary that the generated module carries, unpacked. */
async function binary(): Promise<ArrayBuffer> {
  const text = atob(WASM_GZIP_BASE64);
  const packed = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) packed[i] = text.charCodeAt(i);
  const unpacked = new Blob([packed]).stream().pipeThrough(new DecompressionStream("gzip"));
  const buffer = await new Response(unpacked).arrayBuffer();
  if (buffer.byteLength !== WASM_SIZE) throw new Error("the WebAssembly binary did not unpack to its size");
  return buffer;
}

// Compiled once. Instances come and go (see `call`), the compiled module stays.
let compiled: Promise<WebAssembly.Module> | undefined;
let current: Promise<Instance> | undefined;

function instance(): Promise<Instance> {
  if (current === undefined) {
    compiled ??= binary().then((buffer) => WebAssembly.compile(buffer));
    const started = compiled.then(async (module) => {
      const created = createInstance();
      await created.init({ module_or_path: module });
      return created;
    });
    current = started;
    // A failed start is not kept: the next call tries again, so a page that
    // fixes its policy, or a transient failure, does not need a reload.
    started.catch(() => {
      if (current === started) {
        current = undefined;
        compiled = undefined;
      }
    });
  }
  return current;
}

/** Run one operation of the core, converting whatever goes wrong. */
export async function call<T>(run: (wasm: Instance) => T): Promise<T> {
  let wasm: Instance;
  try {
    wasm = await instance();
  } catch {
    throw wasmUnavailable();
  }
  try {
    return run(wasm);
  } catch (error) {
    const known = coreError(error);
    if (known) throw known;
    // Not an error of the core: a panic, which WebAssembly reports as a trap.
    // Nothing unwinds there, so what the instance was holding stays as it was.
    // It is not used again: the next call starts a new one.
    if (current !== undefined) current = undefined;
    throw internalError();
  }
}
