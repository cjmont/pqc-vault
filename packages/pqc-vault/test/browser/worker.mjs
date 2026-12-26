// A round trip inside a web worker: no window, no document.
import { generateKeypair, open, seal } from "/dist/web.mjs";

try {
  const { publicKey, secretKey } = await generateKeypair();
  const sealed = await seal(new TextEncoder().encode("inside a worker"), publicKey);
  postMessage(new TextDecoder().decode(await open(sealed, secretKey)));
} catch (error) {
  postMessage(`failed: ${error?.code} ${error?.message}`);
}
