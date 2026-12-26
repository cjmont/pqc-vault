# pqc-vault in Angular

**English** · [Español](#español)

A form that is encrypted inside the browser with the server's public key
(X25519 + ML-KEM-768), opened on the server with the secret key, and answered
with a signed receipt that the page verifies. Built with Angular 22.3.

The step-by-step explanation is the tutorial
[Post-quantum encryption in Angular](https://cjmont.github.io/pqc-vault/post-quantum-encryption-angular/).

```bash
npm install
npm run keys     # two key pairs: public keys for the page, secret keys for the server
npm run build
npm start
```

Open the address it prints, type a message and send it. For development, leave `npm start` running and run `npm run dev` in another terminal: `ng serve` serves the page and forwards `/api` to the server.

`npm test` drives the sample in Chromium with Playwright
(`npx playwright install chromium` the first time). The Angular CLI 22 asks for Node.js 22.22.3 or newer.

| File | What it does |
| --- | --- |
| `scripts/generate-keys.mjs` | Writes `src/app/keys.ts` (public keys) and `.env` (secret keys). |
| `src/app/vault.ts` | The service: seals with `pqc-vault/web`, sends with `HttpClient`, checks the receipt. |
| `src/app/app.ts` | The component: a submit handler and a signal. |
| `src/styles.css` | The look of the page. `angular.json` turns off the inlining of critical CSS, which the policy would block. |
| `server.mjs` | Serves the built page with a Content-Security-Policy, opens what arrives and signs the receipt with `pqc-vault`. |
| `test/e2e.test.mjs` | Drives the built page and `ng serve` in a browser. |

The page holds public keys only. The secret keys never leave the server, and
the key files that `npm run keys` writes are not committed.

---

## Español

Un formulario que se cifra dentro del navegador con la clave pública del
servidor (X25519 + ML-KEM-768), se abre en el servidor con la clave secreta y
se responde con un recibo firmado que la página verifica. Hecho con Angular 22.3.

La explicación paso a paso es el tutorial
[Encriptación postcuántica en Angular](https://cjmont.github.io/pqc-vault/es/encriptacion-postcuantica-angular/).

```bash
npm install
npm run keys     # dos pares de claves: públicas para la página, secretas para el servidor
npm run build
npm start
```

Abre la dirección que imprime, escribe un mensaje y envíalo. Para desarrollar, deja `npm start` en marcha y ejecuta `npm run dev` en otra terminal: `ng serve` sirve la página y reenvía `/api` al servidor.

`npm test` maneja el ejemplo en Chromium con Playwright
(`npx playwright install chromium` la primera vez). La CLI de Angular 22 pide Node.js 22.22.3 o posterior.

| Archivo | Qué hace |
| --- | --- |
| `scripts/generate-keys.mjs` | Escribe `src/app/keys.ts` (claves públicas) y `.env` (claves secretas). |
| `src/app/vault.ts` | El servicio: sella con `pqc-vault/web`, envía con `HttpClient` y comprueba el recibo. |
| `src/app/app.ts` | El componente: un manejador de submit y un signal. |
| `src/styles.css` | El aspecto de la página. `angular.json` desactiva la inserción en línea del CSS crítico, que la política bloquearía. |
| `server.mjs` | Sirve la página compilada con una Content-Security-Policy, abre lo que llega y firma el recibo con `pqc-vault`. |
| `test/e2e.test.mjs` | Maneja en un navegador la página compilada y `ng serve`. |

La página solo tiene claves públicas. Las claves secretas no salen del
servidor, y los archivos de claves que escribe `npm run keys` no se suben al
repositorio.
