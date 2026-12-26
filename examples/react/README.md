# pqc-vault in React

**English** · [Español](#español)

A form that is encrypted inside the browser with the server's public key
(X25519 + ML-KEM-768), opened on the server with the secret key, and answered
with a signed receipt that the page verifies. Built with React 19.3 and Vite 8.

The step-by-step explanation is the tutorial
[Post-quantum encryption in React](https://cjmont.github.io/pqc-vault/post-quantum-encryption-react/).

```bash
npm install
npm run keys     # two key pairs: public keys for the page, secret keys for the server
npm run build
npm start
```

Open the address it prints, type a message and send it. For development, leave `npm start` running and run `npm run dev` in another terminal: Vite serves the page and forwards `/api` to the server.

`npm test` drives the sample in Chromium with Playwright
(`npx playwright install chromium` the first time).

| File | What it does |
| --- | --- |
| `scripts/generate-keys.mjs` | Writes `.env` with the four keys. |
| `src/vault.ts` | Everything the page does with `pqc-vault/web`: seal for the server, check a receipt. |
| `src/SecureForm.tsx` | The component: a form action with `useActionState`. |
| `src/index.css` | The look of the page: a file of its own origin, which the policy allows. |
| `server.mjs` | Serves the built page with a Content-Security-Policy, opens what arrives and signs the receipt with `pqc-vault`. |
| `test/e2e.test.mjs` | Drives the built page and the Vite development server in a browser. |

The page holds public keys only. The secret keys never leave the server, and
the key files that `npm run keys` writes are not committed.

---

## Español

Un formulario que se cifra dentro del navegador con la clave pública del
servidor (X25519 + ML-KEM-768), se abre en el servidor con la clave secreta y
se responde con un recibo firmado que la página verifica. Hecho con React 19.3 and Vite 8.

La explicación paso a paso es el tutorial
[Encriptación postcuántica en React](https://cjmont.github.io/pqc-vault/es/encriptacion-postcuantica-react/).

```bash
npm install
npm run keys     # dos pares de claves: públicas para la página, secretas para el servidor
npm run build
npm start
```

Abre la dirección que imprime, escribe un mensaje y envíalo. Para desarrollar, deja `npm start` en marcha y ejecuta `npm run dev` en otra terminal: Vite sirve la página y reenvía `/api` al servidor.

`npm test` maneja el ejemplo en Chromium con Playwright
(`npx playwright install chromium` la primera vez).

| Archivo | Qué hace |
| --- | --- |
| `scripts/generate-keys.mjs` | Escribe `.env` con las cuatro claves. |
| `src/vault.ts` | Todo lo que la página hace con `pqc-vault/web`: sellar para el servidor y comprobar un recibo. |
| `src/SecureForm.tsx` | El componente: una acción de formulario con `useActionState`. |
| `src/index.css` | El aspecto de la página: un archivo de su propio origen, que la política permite. |
| `server.mjs` | Sirve la página compilada con una Content-Security-Policy, abre lo que llega y firma el recibo con `pqc-vault`. |
| `test/e2e.test.mjs` | Maneja en un navegador la página compilada y el servidor de desarrollo de Vite. |

La página solo tiene claves públicas. Las claves secretas no salen del
servidor, y los archivos de claves que escribe `npm run keys` no se suben al
repositorio.
