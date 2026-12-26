// The server of the sample: it serves the built page and receives what the
// page seals. It holds the two secret keys; the page never sees them.
//
//   node --env-file=.env server.mjs
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, normalize } from "node:path";

import { open, publicKeyFromSecret, sign } from "pqc-vault";

const VAULT_SECRET_KEY = Buffer.from(process.env.VAULT_SECRET_KEY ?? "", "base64");
const RECEIPT_SECRET_KEY = Buffer.from(process.env.RECEIPT_SECRET_KEY ?? "", "base64");
// The same bytes the page uses (src/vault.ts).
const PURPOSE = Buffer.from("example/contact-form/v1");
const RECEIPT = Buffer.from("example/receipt/v1");

// The public keys the page was built with (src/app/keys.ts), read as text.
const keysFile = await readFile(join(import.meta.dirname, "src", "app", "keys.ts"), "utf8");
const PUBLIC = Object.fromEntries(Array.from(keysFile.matchAll(/export const (\w+) = "([^"]+)";/g), (found) => [found[1], found[2]]));

// Fail at start, not at the first request: the secret keys must be the ones
// that pair with the public keys the page was built with.
for (const [name, secret, published] of [
  ["VAULT", VAULT_SECRET_KEY, PUBLIC.VAULT_PUBLIC_KEY],
  ["RECEIPT", RECEIPT_SECRET_KEY, PUBLIC.RECEIPT_PUBLIC_KEY],
]) {
  const expected = (await publicKeyFromSecret(secret)).toString("base64");
  if (expected !== published) throw new Error(`${name}: the secret key does not pair with the public key in src/app/keys.ts`);
}

// Only scripts of this origin, and WebAssembly. No 'unsafe-eval', no inline
// script: what an injected script could do with the page is what this limits.
const POLICY = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "object-src 'none'",
  // Angular's index.html has <base href="/">.
  "base-uri 'self'",
  "frame-ancestors 'none'",
].join("; ");

const MAX_BODY = 64 * 1024;
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml" };
const DIST = join(import.meta.dirname, "dist", "example", "browser");

async function body(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_BODY) return undefined;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

const server = createServer(async (request, response) => {
  const { pathname } = new URL(request.url, "http://localhost");

  if (pathname === "/api/messages" && request.method === "POST") {
    const sealed = await body(request);
    if (sealed === undefined) return response.writeHead(413).end();
    let message;
    try {
      message = await open(sealed, VAULT_SECRET_KEY, { aad: PURPOSE });
    } catch {
      // Not sealed to this server, changed on the way, or sealed for something
      // else. The reason is not told apart, and it is not echoed back.
      return response.writeHead(400).end();
    }
    // A real server stores or forwards the message here. The sample only
    // says that it could read it, and never logs what it says.
    console.log(`opened a message of ${message.length} bytes`);
    const receipt = await sign(sealed, RECEIPT_SECRET_KEY, { context: RECEIPT });
    return response.writeHead(200, { "Content-Type": "application/octet-stream" }).end(receipt);
  }

  if (request.method !== "GET") return response.writeHead(405).end();
  // The built page. Anything that is not a file of dist/ is the page itself.
  const wanted = normalize(join(DIST, pathname));
  const path = wanted.startsWith(DIST) && extname(wanted) ? wanted : join(DIST, "index.html");
  try {
    const file = await readFile(path);
    response
      .writeHead(200, {
        "Content-Type": TYPES[extname(path)] ?? "application/octet-stream",
        "Content-Security-Policy": POLICY,
        "X-Content-Type-Options": "nosniff",
      })
      .end(file);
  } catch {
    response.writeHead(404).end();
  }
});

const port = Number(process.env.PORT ?? 8787);
server.listen(port, "127.0.0.1", () => console.log(`http://127.0.0.1:${server.address().port}`));
