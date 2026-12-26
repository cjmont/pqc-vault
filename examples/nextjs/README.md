# pqc-vault in Next.js

**English** · [Español](#español)

A form that is encrypted inside the browser with the server's public key
(X25519 + ML-KEM-768), opened on the server with the secret key, and answered
with a signed receipt that the page verifies. Built with Next.js 16.5 (App Router) and React 19.3.

The step-by-step explanation is the tutorial
[Post-quantum encryption in Next.js](https://cjmont.github.io/pqc-vault/post-quantum-encryption-nextjs/).

```bash
npm install
npm run keys     # two key pairs: public keys for the page, secret keys for the server
npm run build
npm start
```

Open the address it prints, type a message and send it. `npm run dev` runs the same application in development.

`npm test` drives the sample in Chromium with Playwright
(`npx playwright install chromium` the first time).

| File | What it does |
| --- | --- |
| `next.config.ts` | `serverExternalPackages: ["pqc-vault"]`, so that the native addon is not bundled. |
| `scripts/generate-keys.mjs` | Writes `.env.local` with the four keys. |
| `lib/vault-client.ts` | What the browser does, with `pqc-vault/web`. |
| `lib/vault-server.ts` | What the server does, with `pqc-vault`. Marked `server-only`. |
| `app/secure-form.tsx` | The Client Component: a form action that runs in the browser. |
| `app/api/messages/route.ts` | The Route Handler that opens the message and signs the receipt. |
| `proxy.ts` | The Content-Security-Policy, with a nonce per request and `'wasm-unsafe-eval'`. |
| `test/e2e.test.mjs` | Drives `next start` and `next dev` in a browser, and checks that no secret key is served. |

The page holds public keys only. The secret keys never leave the server, and
the key files that `npm run keys` writes are not committed.

---

## Español

Un formulario que se cifra dentro del navegador con la clave pública del
servidor (X25519 + ML-KEM-768), se abre en el servidor con la clave secreta y
se responde con un recibo firmado que la página verifica. Hecho con Next.js 16.5 (App Router) and React 19.3.

La explicación paso a paso es el tutorial
[Encriptación postcuántica en Next.js](https://cjmont.github.io/pqc-vault/es/encriptacion-postcuantica-nextjs/).

```bash
npm install
npm run keys     # dos pares de claves: públicas para la página, secretas para el servidor
npm run build
npm start
```

Abre la dirección que imprime, escribe un mensaje y envíalo. `npm run dev` ejecuta la misma aplicación en desarrollo.

`npm test` maneja el ejemplo en Chromium con Playwright
(`npx playwright install chromium` la primera vez).

| Archivo | Qué hace |
| --- | --- |
| `next.config.ts` | `serverExternalPackages: ["pqc-vault"]`, para que el módulo nativo no se empaquete. |
| `scripts/generate-keys.mjs` | Escribe `.env.local` con las cuatro claves. |
| `lib/vault-client.ts` | Lo que hace el navegador, con `pqc-vault/web`. |
| `lib/vault-server.ts` | Lo que hace el servidor, con `pqc-vault`. Marcado con `server-only`. |
| `app/secure-form.tsx` | El componente de cliente: una acción de formulario que se ejecuta en el navegador. |
| `app/api/messages/route.ts` | El Route Handler que abre el mensaje y firma el recibo. |
| `proxy.ts` | La Content-Security-Policy, con un nonce por petición y `'wasm-unsafe-eval'`. |
| `test/e2e.test.mjs` | Maneja `next start` y `next dev` en un navegador, y comprueba que no se sirve ninguna clave secreta. |

La página solo tiene claves públicas. Las claves secretas no salen del
servidor, y los archivos de claves que escribe `npm run keys` no se suben al
repositorio.
