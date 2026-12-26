---
key: angular-tutorial
slug: encriptacion-postcuantica-angular
sample: examples/angular
headline: Encriptación postcuántica en Angular: un servicio que cifra en el navegador
title: Encriptación postcuántica en Angular: tutorial paso a paso
description: Encriptación postcuántica en Angular. Un servicio sella un formulario en el navegador con X25519 y ML-KEM-768, HttpClient envía los bytes y el servidor los abre.
tagline: Un servicio de Angular que cifra lo que escribe el usuario antes de que salga de la página, con signals, HttpClient y un chunk diferido.
about: Angular (web framework) | https://en.wikipedia.org/wiki/Angular_(web_framework)
---

## Qué vas a construir {#goal}

Una aplicación Angular en la que un formulario se cifra dentro del navegador, de modo que solo tu servidor pueda leerlo. Un servicio sella el texto con la clave pública del servidor, envía los bytes sellados con `HttpClient` y comprueba un recibo firmado. El servidor abre el mensaje con una clave secreta que nunca llega al navegador.

![El formulario del ejemplo, con un mensaje escrito y todavía sin enviar.](shot:angular-form "Captura de la página del ejemplo, titulada pqc-vault in Angular. Bajo una frase que dice que lo que escribes se cifra en esta página con la clave pública del servidor, un cuadro llamado Message contiene el texto IBAN ES91 2100 0418 4502 0005 1332, y debajo hay un botón, Send encrypted.")

El cifrado es postcuántico híbrido: X25519 y ML-KEM-768 acuerdan la clave y AES-256-GCM cifra el texto. En el navegador se ejecuta como WebAssembly, compilado a partir del mismo código Rust que el paquete de Node.js. Cada archivo de esta página forma parte de un [proyecto de ejemplo del repositorio](https://github.com/cjmont/pqc-vault/tree/main/examples/angular), hecho con Angular 22.3, con una prueba que lo maneja en un navegador real.

![Lo que hacen la página y el servidor, en orden, cuando el usuario envía el formulario.](figure:browser-flow-angular)

## Paso 1: instalar {#install}

```bash
npm install pqc-vault
```

El paquete tiene dos entradas. Reciben los mismos argumentos y escriben los mismos bytes, así que lo que sella una lo abre la otra.

| Entrada | Dónde se ejecuta | Qué es | Devuelve |
| --- | --- | --- | --- |
| `pqc-vault` | Node.js 20 y posteriores | Un módulo nativo | `Buffer` |
| `pqc-vault/web` | Navegadores y web workers | WebAssembly | `Uint8Array` |

Una aplicación Angular importa `pqc-vault/web`. No hay nada que añadir a `angular.json`: ningún recurso que copiar, ningún loader y ninguna llamada de inicialización. El WebAssembly viaja dentro del módulo de JavaScript y arranca en la primera llamada.

## Paso 2: crear las claves {#keys}

Dos pares de claves, creados una sola vez por un script que se ejecuta en Node.js. Un par cifra y el otro firma recibos. Las claves públicas van a un archivo TypeScript que la aplicación compila. Las claves secretas van a `.env`, que solo lee el servidor.

```mjs
// Escribe las claves de esta copia del ejemplo. Ejecútalo una vez.
//
// src/app/keys.ts recibe las dos claves públicas: se compila dentro del
// bundle, que es donde deben estar las claves públicas. .env recibe las dos
// claves secretas: solo lo lee server.mjs, y nada bajo src/ lo importa.
import { existsSync, writeFileSync } from "node:fs";

import { generateKeypair, generateSigningKeypair } from "pqc-vault";

if (existsSync(".env")) {
  console.error(".env already exists: delete it to make new keys (what was sealed to the old ones stays sealed)");
  process.exit(1);
}

const vault = await generateKeypair();
const receipt = await generateSigningKeypair();

writeFileSync(
  "src/app/keys.ts",
  [
    "// Written by scripts/generate-keys.mjs. Public keys, base64.",
    `export const VAULT_PUBLIC_KEY = "${vault.publicKey.toString("base64")}";`,
    `export const RECEIPT_PUBLIC_KEY = "${receipt.publicKey.toString("base64")}";`,
    "",
  ].join("\n"),
);
writeFileSync(
  ".env",
  [
    `VAULT_SECRET_KEY=${vault.secretKey.toString("base64")}`,
    `RECEIPT_SECRET_KEY=${receipt.secretKey.toString("base64")}`,
    "",
  ].join("\n"),
  { mode: 0o600 },
);
console.log("wrote src/app/keys.ts (two public keys for the page) and .env (two secret keys for the server)");
```

Una aplicación Angular no tiene variables de entorno en el navegador: lo que necesita se compila dentro. Eso hace que la frontera se vea bien. Lo que está bajo `src/` llega al navegador, y una clave secreta nunca debe estar ahí. Una clave pública no es un secreto, y lo único que permite es cifrar mensajes para tu servidor.

## Paso 3: un servicio que cifra {#service}

Los componentes no deberían manejar claves. Un servicio las guarda y tiene un método que dice lo que hace la aplicación: enviar un mensaje que solo el servidor puede leer.

```ts
import { HttpClient } from "@angular/common/http";
import { Service, inject } from "@angular/core";
import { firstValueFrom } from "rxjs";

import { RECEIPT_PUBLIC_KEY, VAULT_PUBLIC_KEY } from "./keys";

const encoder = new TextEncoder();

// Para qué es este mensaje sellado. El servidor abre con los mismos bytes, así
// que un mensaje sellado para este formulario no sirve en otro endpoint.
const PURPOSE = encoder.encode("example/contact-form/v1");
// Para qué firma el servidor sus recibos.
const RECEIPT = encoder.encode("example/receipt/v1");

function fromBase64(text: string): Uint8Array {
  return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}

/**
 * Todo lo que la página hace con pqc-vault. Los componentes inyectan este
 * servicio y nunca tocan una clave.
 */
@Service()
export class Vault {
  private readonly http = inject(HttpClient);

  // Claves públicas, compiladas dentro del bundle: la página confía en ellas
  // tanto como en su propio código.
  private readonly vaultKey = fromBase64(VAULT_PUBLIC_KEY);
  private readonly receiptKey = fromBase64(RECEIPT_PUBLIC_KEY);

  // Se carga en el primer uso: el WebAssembly pasa a un chunk propio y queda
  // fuera del bundle inicial y de su presupuesto de tamaño.
  private readonly library = () => import("pqc-vault/web");

  /**
   * Cifra `message` para el servidor, lo envía y comprueba el recibo.
   * Se resuelve con el número de bytes que viajaron; falla si el servidor
   * rechazó el mensaje o su recibo no es válido.
   */
  async send(message: string): Promise<number> {
    const { seal, verify } = await this.library();

    const sealed = await seal(encoder.encode(message), this.vaultKey, { aad: PURPOSE });
    const receipt = await firstValueFrom(
      this.http.post("/api/messages", sealed.buffer, {
        headers: { "Content-Type": "application/octet-stream" },
        responseType: "arraybuffer",
      }),
    );

    // La respuesta es una firma sobre lo enviado. Comprobarla con la clave del
    // bundle le dice a la página que quien tiene la clave de firma recibió
    // exactamente estos bytes, pasaran por donde pasaran.
    const valid = await verify(sealed, new Uint8Array(receipt), this.receiptKey, { context: RECEIPT });
    if (!valid) throw new Error("the receipt is not valid");
    return sealed.length;
  }
}
```

En qué fijarse en el servicio:

- **`@Service()`** registra la clase para toda la aplicación, e `inject()` le da `HttpClient`. En una versión de Angular sin ese decorador, `@Injectable({ providedIn: "root" })` hace lo mismo.
- **El import está dentro de una función.** La compilación de Angular pone la librería en un chunk diferido propio, de 292 kB. El bundle inicial del ejemplo se queda en 137 kB, muy por debajo de su presupuesto, y el navegador descarga la librería cuando el usuario envía el formulario por primera vez.
- **`HttpClient` envía y recibe bytes.** El cuerpo es el `ArrayBuffer` del mensaje sellado y `responseType: "arraybuffer"` devuelve el recibo como bytes.
- **`aad` y `context` dicen para qué son los bytes.** El servidor usa los mismos valores, así que un mensaje sellado para este formulario no se abre en otro endpoint.
- **`verify` se resuelve con `false`** si la firma no es válida. No lanza una excepción, así que el servicio lo convierte en un error.

## Paso 4: llamarlo desde el componente {#component}

El componente inyecta el servicio y guarda el estado del formulario en un signal. El trabajo empieza en el manejador del evento submit, porque ocurre cuando el usuario pulsa el botón.

```ts
import { HttpErrorResponse } from "@angular/common/http";
import { Component, inject, signal } from "@angular/core";

import { Vault } from "./vault";

type State =
  | { status: "idle" }
  | { status: "sending" }
  | { status: "delivered"; bytes: number }
  | { status: "failed"; reason: string };

@Component({
  selector: "app-root",
  template: `
    <main>
      <h1>pqc-vault in Angular</h1>
      <p>
        What you type is encrypted in this page with the server's public key (X25519 + ML-KEM-768). Only the
        server holds the key that opens it.
      </p>
      <form (submit)="send($event, message.value)">
        <label for="message">Message</label>
        <textarea id="message" #message required rows="4"></textarea>
        <button type="submit" [disabled]="state().status === 'sending'">
          {{ state().status === "sending" ? "Encrypting and sending" : "Send encrypted" }}
        </button>
        @let current = state();
        @if (current.status === "delivered") {
          <p role="status">Delivered: {{ current.bytes }} encrypted bytes, receipt verified.</p>
        }
        @if (current.status === "failed") {
          <p role="alert">Not delivered: {{ current.reason }}</p>
        }
      </form>
    </main>
  `,
})
export class App {
  private readonly vault = inject(Vault);

  protected readonly state = signal<State>({ status: "idle" });

  // El manejador del evento submit: el cifrado lo causa el usuario al pulsar
  // el botón. Escribir en el signal es lo que le dice a Angular que renderice.
  protected async send(event: Event, message: string): Promise<void> {
    event.preventDefault();
    this.state.set({ status: "sending" });
    try {
      this.state.set({ status: "delivered", bytes: await this.vault.send(message) });
    } catch (error) {
      this.state.set({ status: "failed", reason: reasonOf(error) });
    }
  }
}

function reasonOf(error: unknown): string {
  if (error instanceof HttpErrorResponse) return `the server answered ${error.status}`;
  // El mensaje de un PqcVaultError es genérico y se puede mostrar.
  return error instanceof Error ? error.message : "unexpected error";
}
```

El ejemplo se ejecuta sin zone.js, que es lo que trae por defecto una aplicación Angular nueva. El cifrado es asíncrono, y la vista se actualiza cuando termina porque el manejador escribe en un signal. El mensaje de un `PqcVaultError` es un texto fijo que nunca contiene claves ni datos, así que se puede mostrar tal cual.

## Paso 5: abrir el mensaje en el servidor {#server}

El servidor usa la otra entrada, `pqc-vault`, con las claves secretas de su entorno. Puede ser cualquier backend: los bytes sellados tienen el mismo formato en los paquetes de Node.js, Python, Java y Rust. Este es el manejador del servidor del ejemplo, en Node.js:

```mjs
  if (pathname === "/api/messages" && request.method === "POST") {
    const sealed = await body(request);
    if (sealed === undefined) return response.writeHead(413).end();
    let message;
    try {
      message = await open(sealed, VAULT_SECRET_KEY, { aad: PURPOSE });
    } catch {
      // No se selló para este servidor, cambió por el camino o se selló para
      // otra cosa. No se distingue el motivo ni se devuelve.
      return response.writeHead(400).end();
    }
    // Un servidor real guarda o reenvía el mensaje aquí. El ejemplo solo dice
    // que pudo leerlo, y nunca registra lo que dice.
    console.log(`opened a message of ${message.length} bytes`);
    const receipt = await sign(sealed, RECEIPT_SECRET_KEY, { context: RECEIPT });
    return response.writeHead(200, { "Content-Type": "application/octet-stream" }).end(receipt);
  }
```

Al arrancar, el servidor también comprueba que cada clave secreta es la pareja de la clave pública de `src/app/keys.ts`, para que una clave equivocada detenga el despliegue y no al primer usuario.

Para el mensaje de la primera imagen, 34 bytes de texto, la petición lleva 1189 bytes y la respuesta 3379. La prueba del ejemplo comprueba que el texto no está entre los bytes de la petición.

![Los bytes de la petición y de la respuesta del ejemplo, por tipo.](figure:browser-wire)

## Content-Security-Policy {#csp}

El servidor del ejemplo envía esta política con la página. Permite scripts de su propio origen y WebAssembly, y nada más:

```mjs
const POLICY = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "object-src 'none'",
  // El index.html de Angular tiene <base href="/">.
  "base-uri 'self'",
  "frame-ancestors 'none'",
].join("; ");
```

`'wasm-unsafe-eval'` permite que la página compile WebAssembly. A pesar de su nombre, no permite `eval()`. Sin ese valor, una página con una política `script-src` no puede arrancar la librería, y todas las llamadas fallan con el código `ERR_PQC_WASM_UNAVAILABLE`.

El componente del ejemplo no tiene estilos propios. Angular añade los estilos de un componente a la página como elementos de estilo en línea, que una política como esta bloquea salvo que lleven un nonce. La guía de seguridad de Angular explica cómo dárselo.

El aspecto del ejemplo es una sola hoja de estilos global, `src/styles.css`, que es un archivo del mismo origen. Por defecto, una compilación de producción de Angular copia la parte crítica de ese archivo en la página como un estilo en línea y añade un script en línea que carga el resto, y esta política bloquea las dos cosas. El `angular.json` del ejemplo lo desactiva:

```json
"optimization": { "scripts": true, "styles": { "minify": true, "inlineCritical": false }, "fonts": true },
```

## Ejecutarlo {#run}

```bash
git clone https://github.com/cjmont/pqc-vault
cd pqc-vault/examples/angular
npm install
npm run keys
npm run build
npm start
```

Abre la dirección que imprime `npm start`, escribe un mensaje y envíalo. La página responde con el número de bytes que viajaron, que es la longitud del texto más 1155, y dice que el recibo se verificó.

![Después de enviar: el formulario dice cuántos bytes viajaron y que el recibo se verificó.](shot:angular-delivered "Captura de la página del ejemplo, titulada pqc-vault in Angular, después de pulsar Send encrypted. El cuadro llamado Message conserva el texto y, bajo el botón, una línea dice Delivered: 1189 encrypted bytes, receipt verified.")

Para desarrollar, deja `npm start` en marcha y ejecuta `npm run dev` en otra terminal. `ng serve` sirve la página y reenvía `/api` al servidor, como indica `proxy.conf.json`. `npm test` maneja las dos configuraciones en Chromium con Playwright. La CLI de Angular 22 pide Node.js 22.22.3 o posterior.

## Tamaño y velocidad {#performance}

Medido con pqc-vault {{version}} en un ordenador de sobremesa. Los tiempos cambian con la máquina.

| | Medido |
| --- | --- |
| La página al abrirse: Angular, la aplicación y las dos claves públicas | 137 kB, 48 kB con gzip |
| Chunk de la librería, cargado en el primer uso | 292 kB, 215 kB con gzip |
| Primera llamada en una página nueva, que arranca el WebAssembly | 15 ms en Chromium 161, 16 ms en Firefox 162, 59 ms en WebKit 27.2 |
| `seal` u `open` de 1 KiB después de la primera llamada | menos de medio milisegundo |
| Lo que `seal` añade a un mensaje | 1155 bytes |
| Un recibo, que es una firma híbrida | 3379 bytes |

![Lo que descarga la página del ejemplo al abrirse, y al enviar el formulario por primera vez.](figure:browser-load-angular)

![La primera llamada en una página nueva y las posteriores, en tres navegadores.](figure:browser-timing)

## Usarlo de forma segura {#security}

- **Las claves secretas se quedan en el servidor.** Todo lo que está bajo `src/` es público. La página cifra y verifica, el servidor descifra y firma.
- **La página es tan fiable como su código.** La clave pública llega con el JavaScript. Quien pueda cambiar los archivos que sirves puede cambiar la clave o leer el formulario antes de que se cifre. Esto protege el mensaje de todo lo que hay entre el navegador y el servicio que lo abre.
- **Sellar no dice quién envió el mensaje.** Cualquiera puede sellar hacia una clave pública. Autentica al usuario como en cualquier otra petición y limita el tamaño del cuerpo. El ejemplo acepta 64 KiB como máximo.
- **Mantén HTTPS.** TLS autentica al servidor que entrega la página y la clave.
- **No registres el texto.** Ni en la página, ni en el servidor, ni en los informes de errores.

El [tutorial de React]({{page:react-tutorial}}) explica cada una de estas reglas con más detalle. Son las mismas en todos los frameworks.

## Preguntas frecuentes {#faq}

### ¿Puedo usar encriptación postcuántica en Angular?

Sí. `pqc-vault/web` se ejecuta en el navegador como WebAssembly y da a una aplicación Angular cifrado híbrido con X25519 y ML-KEM-768 y firmas con Ed25519 y ML-DSA-65. Impórtalo en un servicio y llámalo desde un manejador de eventos.

### ¿Tengo que cambiar angular.json para cargar el WebAssembly?

No. El WebAssembly está dentro del módulo de JavaScript, así que no hay ningún recurso que declarar ni ningún builder personalizado. El ejemplo usa el builder de aplicaciones por defecto de Angular 22.

### ¿Cuenta para el presupuesto del bundle?

No cuenta para el presupuesto inicial cuando se importa con `import("pqc-vault/web")` dentro de un método. Pasa a ser un chunk diferido de 292 kB. Un import estático al principio de un archivo lo pondría en el bundle inicial.

### ¿Funciona sin zone.js?

Sí. El ejemplo no usa zonas. Las funciones devuelven promesas, y el componente escribe el resultado en un signal, que es lo que hace que Angular renderice.

### ¿Cómo envío los bytes cifrados con HttpClient?

Pasa el `ArrayBuffer` del mensaje sellado como cuerpo, con el tipo de contenido `application/octet-stream`, y pide `responseType: "arraybuffer"` para leer bytes de vuelta.

### ¿Por qué todas las llamadas fallan con ERR_PQC_WASM_UNAVAILABLE?

La Content-Security-Policy de la página no permite WebAssembly. Añade `'wasm-unsafe-eval'` a `script-src`.

## Fuentes {#sources}

- [Proyecto de ejemplo: examples/angular](https://github.com/cjmont/pqc-vault/tree/main/examples/angular), con los archivos de esta página y una prueba en un navegador real
- [pqc-vault en el navegador]({{page:browser-guide}}): la entrada web, su carga, sus errores y sus límites
- [Documentación de pqc-vault]({{page:index}}): la API completa, los tamaños y los códigos de error
- Angular, [Creating and using services](https://angular.dev/guide/di/creating-and-using-services)
- Angular, [Making HTTP requests](https://angular.dev/guide/http/making-requests)
- Angular, [Signals](https://angular.dev/guide/signals)
- Angular, [Security](https://angular.dev/best-practices/security) e [Installation](https://angular.dev/installation)
- MDN, [Content-Security-Policy: script-src](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
