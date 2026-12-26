---
key: react-tutorial
slug: encriptacion-postcuantica-react
sample: examples/react
headline: Encriptación postcuántica en React: cifrar un formulario en el navegador de forma segura
title: Encriptación postcuántica en React: tutorial seguro
description: Encriptación postcuántica en componentes de React. Cifra un formulario en el navegador con X25519 y ML-KEM-768 y ábrelo en el servidor, sin exponer claves secretas.
tagline: Cómo un componente de React cifra lo que escribe el usuario antes de que salga de la página, y las reglas que lo mantienen seguro.
about: React | https://en.wikipedia.org/wiki/React_(software)
---

## Qué vas a construir {#goal}

Un formulario de React que cifra dentro del navegador lo que escribe el usuario, de modo que solo tu servidor pueda leerlo. La página sella el texto con la clave pública del servidor, envía los bytes sellados y comprueba un recibo firmado. El servidor abre el mensaje con una clave secreta que nunca llega al navegador.

![El formulario del ejemplo, con un mensaje escrito y todavía sin enviar.](shot:react-form "Captura de la página del ejemplo, titulada pqc-vault in React. Bajo una frase que dice que lo que escribes se cifra en esta página con la clave pública del servidor, un cuadro llamado Message contiene el texto IBAN ES91 2100 0418 4502 0005 1332, y debajo hay un botón, Send encrypted.")

El cifrado es postcuántico híbrido: X25519 y ML-KEM-768 acuerdan la clave y AES-256-GCM cifra el texto. En el navegador se ejecuta como WebAssembly, compilado a partir del mismo código Rust que el paquete de Node.js. Cada archivo de esta página forma parte de un [proyecto de ejemplo del repositorio](https://github.com/cjmont/pqc-vault/tree/main/examples/react), hecho con React 19.3 y Vite 8, con una prueba que lo maneja en un navegador real.

![Lo que hacen la página y el servidor, en orden, cuando el usuario envía el formulario.](figure:browser-flow-react)

## Por qué cifrar en el navegador {#why}

HTTPS cifra la conexión, y esa protección termina en la primera máquina que cierra el TLS: una CDN, un balanceador de carga, una pasarela de API. A partir de ahí el texto puede cruzar proxies, colas y registros sin cifrar. Un mensaje sellado en la página sigue sellado al pasar por todos ellos, hasta llegar al único servicio que tiene la clave secreta.

Importa sobre todo en datos que deben seguir siendo confidenciales durante años, como documentos de identidad, historiales médicos y datos bancarios. Que cada conexión TLS del camino use un acuerdo de claves postcuántico depende del navegador y de cada servidor por el que pasa. Un mensaje sellado en la página no depende de eso. [Capturar ahora, descifrar después]({{page:harvest-now-decrypt-later}}) explica por qué el tráfico grabado es un riesgo hoy.

## Paso 1: instalar {#install}

```bash
npm install pqc-vault
```

El paquete tiene dos entradas. Reciben los mismos argumentos y escriben los mismos bytes, así que lo que sella una lo abre la otra.

| Entrada | Dónde se ejecuta | Qué es | Devuelve |
| --- | --- | --- | --- |
| `pqc-vault` | Node.js 20 y posteriores | Un módulo nativo | `Buffer` |
| `pqc-vault/web` | Navegadores y web workers | WebAssembly | `Uint8Array` |

Un componente de React importa `pqc-vault/web`. No hay nada que configurar: ninguna llamada de inicialización, ningún archivo `.wasm` que copiar y ningún plugin del empaquetador. El WebAssembly viaja dentro del módulo de JavaScript y arranca en la primera llamada. Vite lo compila tal cual.

## Paso 2: crear las claves {#keys}

El ejemplo usa dos pares de claves, creados una sola vez por un script que se ejecuta en Node.js. El primer par cifra: la página recibe su clave pública y el servidor guarda su clave secreta. El segundo par firma recibos: el servidor guarda su clave secreta y la página recibe su clave pública para verificarlos.

```mjs
// Escribe .env con las claves de esta copia del ejemplo. Ejecútalo una vez.
//
// Los dos valores VITE_ son claves públicas: Vite las pone en el bundle, que
// es donde deben estar. Los otros dos son claves secretas: solo las lee
// server.mjs, y Vite nunca expone una variable sin el prefijo VITE_.
import { existsSync, writeFileSync } from "node:fs";

import { generateKeypair, generateSigningKeypair } from "pqc-vault";

if (existsSync(".env")) {
  console.error(".env already exists: delete it to make new keys (what was sealed to the old ones stays sealed)");
  process.exit(1);
}

const vault = await generateKeypair();
const receipt = await generateSigningKeypair();

writeFileSync(
  ".env",
  [
    `VITE_VAULT_PUBLIC_KEY=${vault.publicKey.toString("base64")}`,
    `VITE_RECEIPT_PUBLIC_KEY=${receipt.publicKey.toString("base64")}`,
    `VAULT_SECRET_KEY=${vault.secretKey.toString("base64")}`,
    `RECEIPT_SECRET_KEY=${receipt.secretKey.toString("base64")}`,
    "",
  ].join("\n"),
  { mode: 0o600 },
);
console.log("wrote .env: two public keys for the page, two secret keys for the server");
```

Vite solo expone a la página las variables cuyo nombre empieza por `VITE_`. Ese prefijo es la frontera: las dos claves públicas la cruzan y las dos claves secretas no. Deja `.env` fuera del repositorio. En producción las claves secretas salen de un gestor de secretos.

Una clave pública no es un secreto. Puede estar en el bundle, donde cualquiera puede leerla. Lo único que permite es cifrar mensajes para tu servidor.

Esta declaración le da a TypeScript las dos variables:

```ts
/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** La clave pública con la que cifra la página (base64). */
  readonly VITE_VAULT_PUBLIC_KEY: string;
  /** La clave pública con la que la página verifica los recibos (base64). */
  readonly VITE_RECEIPT_PUBLIC_KEY: string;
}
```

## Paso 3: poner la criptografía en un solo módulo {#module}

Los componentes no deberían manejar claves. Un módulo las guarda y exporta dos funciones que dicen lo que hace la aplicación: sellar un mensaje para el servidor y comprobar un recibo.

```ts
// Todo lo que la página hace con pqc-vault, en un módulo. Los componentes
// llaman a estas dos funciones y nunca tocan una clave.

import type { Bytes } from "pqc-vault/web";

const encoder = new TextEncoder();

// Para qué es este mensaje sellado. El servidor abre con los mismos bytes, así
// que un mensaje sellado para este formulario no sirve en otro endpoint.
const PURPOSE = encoder.encode("example/contact-form/v1");
// Para qué firma el servidor sus recibos.
const RECEIPT = encoder.encode("example/receipt/v1");

// Las claves públicas viajan con el bundle: la página confía en ellas tanto
// como en su propio código. Son públicas, así que no hay nada que esconder.
const VAULT_PUBLIC_KEY = fromBase64(import.meta.env.VITE_VAULT_PUBLIC_KEY);
const RECEIPT_PUBLIC_KEY = fromBase64(import.meta.env.VITE_RECEIPT_PUBLIC_KEY);

// Se carga en el primer uso: el WebAssembly queda fuera del primer pintado.
const vault = () => import("pqc-vault/web");

function fromBase64(text: string): Uint8Array {
  return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}

/** Cifra `message` para que solo el servidor pueda leerlo. */
export async function sealForServer(message: string): Promise<Bytes> {
  const { seal } = await vault();
  return seal(encoder.encode(message), VAULT_PUBLIC_KEY, { aad: PURPOSE });
}

/** Si `receipt` es la firma del servidor sobre exactamente estos bytes sellados. */
export async function isReceiptFor(sealed: Uint8Array, receipt: Uint8Array): Promise<boolean> {
  const { verify } = await vault();
  return verify(sealed, receipt, RECEIPT_PUBLIC_KEY, { context: RECEIPT });
}
```

Tres decisiones de este archivo importan:

- **El import está dentro de una función.** El empaquetador pone la librería en un chunk propio, de 291 KB (214 KB con gzip), que el navegador descarga cuando el usuario envía el formulario por primera vez y no con la página.
- **`aad` y `context` dicen para qué son los bytes.** El servidor usa los mismos valores, así que un mensaje sellado para este formulario no se abre en otro endpoint, y un recibo no se verifica como otra cosa.
- **Son funciones normales.** No hay hook, ni provider, ni estado. Son asíncronas y no dependen de React.

## Paso 4: cifrar en una acción de formulario {#component}

Cifrar y enviar ocurre porque el usuario pulsó un botón, así que su sitio es el manejador de ese evento. En React 19 el manejador de un formulario es su `action`: React la llama con los campos del formulario, y `useActionState` le da al componente el resultado y un indicador de que está en curso.

```tsx
import { useActionState } from "react";

import { isReceiptFor, sealForServer } from "./vault.ts";

type State =
  | { status: "idle" }
  | { status: "delivered"; bytes: number }
  | { status: "failed"; reason: string };

// Una acción de formulario: React la llama al enviar, con los campos del
// formulario. El cifrado lo causa el usuario al pulsar el botón, así que va
// aquí y no en un Efecto.
async function send(_previous: State, form: FormData): Promise<State> {
  const message = String(form.get("message") ?? "");
  try {
    const sealed = await sealForServer(message);
    const response = await fetch("/api/messages", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream" },
      body: sealed,
    });
    if (!response.ok) return { status: "failed", reason: `the server answered ${response.status}` };

    // La respuesta es una firma sobre lo enviado. Comprobarla con la clave del
    // bundle le dice a la página que quien tiene la clave de firma recibió
    // exactamente estos bytes, pasaran por donde pasaran.
    const receipt = new Uint8Array(await response.arrayBuffer());
    if (!(await isReceiptFor(sealed, receipt))) {
      return { status: "failed", reason: "the receipt is not valid" };
    }
    return { status: "delivered", bytes: sealed.length };
  } catch (error) {
    // El mensaje de un PqcVaultError es genérico y se puede mostrar.
    return { status: "failed", reason: error instanceof Error ? error.message : "unexpected error" };
  }
}

export function SecureForm() {
  const [state, action, pending] = useActionState(send, { status: "idle" });

  return (
    <form action={action}>
      <label htmlFor="message">Message</label>
      <textarea id="message" name="message" required rows={4} />
      <button type="submit" disabled={pending}>
        {pending ? "Encrypting and sending" : "Send encrypted"}
      </button>
      {state.status === "delivered" && (
        <p role="status">Delivered: {state.bytes} encrypted bytes, receipt verified.</p>
      )}
      {state.status === "failed" && <p role="alert">Not delivered: {state.reason}</p>}
    </form>
  );
}
```

En qué fijarse en el componente:

- **No hay ningún Efecto.** Aquí nada se ejecuta porque el componente se haya renderizado. La documentación de React pone los efectos secundarios de una acción del usuario en los manejadores de eventos. En desarrollo, además, el modo estricto ejecuta cada Efecto una vez de más, así que un Efecto que envía enviaría dos veces.
- **La acción se ejecuta en el navegador.** No es una función de servidor. El texto se sella antes de hacer ninguna petición. Una función de servidor recibiría el texto sin cifrar y solo podría cifrarlo después.
- **`pending` desactiva el botón** mientras el mensaje se sella y se envía.
- **Los fallos son valores.** La acción devuelve el estado que hay que mostrar. El mensaje de un `PqcVaultError` es un texto fijo que nunca contiene claves ni datos, así que se puede mostrar tal cual.
- **El recibo se comprueba antes de que la página diga "delivered".** `verify` se resuelve con `false` si la firma no es válida. No lanza una excepción, así que hay que leer su resultado.

Si gestionas el estado por tu cuenta, llama a las mismas dos funciones desde un manejador `onSubmit` u `onClick`. No las llames mientras el componente se renderiza: el cuerpo de un componente puede ejecutarse muchas veces y no debe iniciar peticiones.

## Paso 5: abrir el mensaje en el servidor {#server}

El servidor usa la otra entrada, `pqc-vault`, con las claves secretas de su entorno. Al arrancar comprueba que cada clave secreta es la pareja de la clave pública con la que se compiló la página, para que una clave equivocada detenga el despliegue y no al primer usuario.

```mjs
import { open, publicKeyFromSecret, sign } from "pqc-vault";

const VAULT_SECRET_KEY = Buffer.from(process.env.VAULT_SECRET_KEY ?? "", "base64");
const RECEIPT_SECRET_KEY = Buffer.from(process.env.RECEIPT_SECRET_KEY ?? "", "base64");
// Los mismos bytes que usa la página (src/vault.ts).
const PURPOSE = Buffer.from("example/contact-form/v1");
const RECEIPT = Buffer.from("example/receipt/v1");

// Fallar al arrancar y no en la primera petición: las claves secretas deben
// ser las parejas de las claves públicas con las que se compiló la página.
for (const [name, secret, published] of [
  ["VAULT", VAULT_SECRET_KEY, process.env.VITE_VAULT_PUBLIC_KEY],
  ["RECEIPT", RECEIPT_SECRET_KEY, process.env.VITE_RECEIPT_PUBLIC_KEY],
]) {
  const expected = (await publicKeyFromSecret(secret)).toString("base64");
  if (expected !== published) throw new Error(`${name}: the secret key does not pair with the public key in .env`);
}
```

Este es el manejador que recibe el formulario. Abre el mensaje y responde con una firma sobre los bytes sellados que recibió:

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

El servidor no tiene que ser Node.js. Los bytes sellados tienen el mismo formato en todos los paquetes de pqc-vault, así que un servicio en Python, Java o Rust abre lo que selló la página.

Para el mensaje de la primera imagen, 34 bytes de texto, la petición lleva 1189 bytes y la respuesta 3379. La prueba del ejemplo comprueba que el texto no está entre los bytes de la petición.

![Los bytes de la petición y de la respuesta del ejemplo, por tipo.](figure:browser-wire)

## Usarlo de forma segura {#security}

Cifrar en la página protege el mensaje después de que sale del navegador. No hace que la página en sí sea de fiar. Estas son las reglas que sigue el ejemplo.

### Las claves secretas se quedan en el servidor

Todo lo que está en el bundle, en `localStorage`, en una cookie que los scripts pueden leer o en el estado de React lo puede leer cualquier script que se ejecute en la página. Distribuye solo claves públicas. La página cifra y verifica. El servidor descifra y firma.

Si un diseño necesita que el navegador descifre, crea la clave en ese navegador con `generateKeypair()`, no la envíes a ningún sitio y acepta que un script inyectado en la página puede usarla. No envíes una clave secreta del servidor a la página.

### La página es tan fiable como su código

La clave pública llega con el JavaScript, desde el mismo servidor. Quien pueda cambiar los archivos que sirves puede sustituir la clave o leer el formulario antes de que se cifre. Por eso esto no es cifrado de extremo a extremo entre dos usuarios. Protege el mensaje de todo lo que hay entre el navegador y el servicio que lo abre, y no de ese servicio ni de quien controle la página.

Lo que reduce ese riesgo es el trabajo de siempre: pocas dependencias, ningún script de terceros en las páginas que manejan datos sensibles y una Content-Security-Policy.

### Define una Content-Security-Policy

El servidor del ejemplo envía esta política con la página. Permite scripts de su propio origen y WebAssembly, y nada más:

```mjs
const POLICY = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
].join("; ");
```

`'wasm-unsafe-eval'` permite que la página compile WebAssembly. A pesar de su nombre, no permite `eval()`. Sin ese valor, una página con una política `script-src` no puede arrancar la librería, y todas las llamadas fallan con el código `ERR_PQC_WASM_UNAVAILABLE`. No añadas `'unsafe-eval'` para arreglarlo.

La hoja de estilos del ejemplo es un archivo del mismo origen, que `default-src 'self'` permite. Los estilos y los scripts en línea no están permitidos.

### Sellar no dice quién envió el mensaje

La clave pública es pública, así que cualquiera puede enviar a tu servidor un mensaje sellado, con tu página o sin ella. Autentica al usuario como en cualquier otra petición, limita el tamaño del cuerpo y valida el contenido después de abrirlo. El ejemplo acepta 64 KiB como máximo y responde 400 a todo lo que no se abre, sin decir por qué.

### Que el texto sin cifrar viva poco

No escribas el texto en registros, analíticas ni informes de errores, ni en la página ni en el servidor. En el ejemplo vive en el campo del formulario y en una variable local de la acción. La librería borra sus propias copias de las claves y del texto de la memoria de WebAssembly al terminar cada llamada. Las cadenas de JavaScript no se pueden borrar, y es un motivo más para que no salgan de ahí.

## Ejecutarlo {#run}

```bash
git clone https://github.com/cjmont/pqc-vault
cd pqc-vault/examples/react
npm install
npm run keys
npm run build
npm start
```

Abre la dirección que imprime `npm start`, escribe un mensaje y envíalo. La página responde con el número de bytes que viajaron, que es la longitud del texto más 1155, y dice que el recibo se verificó. La terminal del servidor dice que abrió un mensaje, y nunca lo que decía.

![Después de enviar: el formulario dice cuántos bytes viajaron y que el recibo se verificó. React vacía el cuadro cuando termina la acción.](shot:react-delivered "Captura de la misma página después de pulsar Send encrypted. El cuadro llamado Message está vacío otra vez y, bajo el botón, una línea dice Delivered: 1189 encrypted bytes, receipt verified.")

Para desarrollar, deja `npm start` en marcha y ejecuta `npm run dev` en otra terminal. Vite sirve la página con recarga en caliente y reenvía `/api` al servidor. `npm test` maneja las dos configuraciones en Chromium con Playwright.

## Tamaño y velocidad {#performance}

Medido con pqc-vault {{version}} en un ordenador de sobremesa. Los tiempos cambian con la máquina. Los tamaños no.

| | Medido |
| --- | --- |
| La página al abrirse: React, la aplicación y las dos claves públicas | 227 kB, 73 kB con gzip |
| Chunk de la librería, cargado en el primer uso | 292 kB, 215 kB con gzip |
| Primera llamada en una página nueva, que arranca el WebAssembly | 15 ms en Chromium 161, 16 ms en Firefox 162, 59 ms en WebKit 27.2 |
| `seal` u `open` de 1 KiB después de la primera llamada | menos de medio milisegundo |
| Lo que `seal` añade a un mensaje | 1155 bytes |
| Un recibo, que es una firma híbrida | 3379 bytes |

![Lo que descarga la página del ejemplo al abrirse, y al enviar el formulario por primera vez.](figure:browser-load-react)

![La primera llamada en una página nueva y las posteriores, en tres navegadores.](figure:browser-timing)

## Antes de producción {#production}

- **Mantén HTTPS.** Sellar no lo sustituye. TLS es lo que autentica al servidor que entrega el código y la clave pública.
- **Planifica la rotación.** Una página cargada ayer sigue teniendo la clave pública de ayer. Envía un identificador de clave con cada mensaje y conserva la clave secreta anterior en el servidor mientras pueda haber páginas abiertas que se compilaron con ella.
- **Abre lo más tarde posible.** El servicio que tiene la clave secreta no tiene que ser el servidor web. La capa web puede guardar o reenviar los bytes sellados sin poder leerlos.
- **Autentica y limita.** Un mensaje sellado no prueba quién lo envió.
- **Mantén limpia la página.** Todos los scripts de la página pueden leer el formulario. Revisa las dependencias y deja los scripts de terceros fuera de estas páginas.

## Preguntas frecuentes {#faq}

### ¿Puedo usar encriptación postcuántica en una aplicación de React?

Sí. `pqc-vault/web` se ejecuta en el navegador como WebAssembly y da a los componentes de React cifrado híbrido con X25519 y ML-KEM-768 y firmas con Ed25519 y ML-DSA-65. Impórtalo en el módulo que guarda tus claves y llámalo desde una acción de formulario o un manejador de eventos.

### ¿Tengo que configurar Vite para cargar el WebAssembly?

No. El WebAssembly está dentro del módulo de JavaScript, así que no hay ningún archivo `.wasm` que servir, ningún plugin y ninguna llamada de inicialización. El ejemplo se compila con la configuración por defecto de Vite 8.

### ¿Debo cifrar dentro de useEffect?

No. Cifra en el evento que lo pide: una acción de formulario, `onSubmit` u `onClick`. Un Efecto se ejecuta porque un componente se renderizó, y en desarrollo el modo estricto lo ejecuta dos veces.

### ¿Es seguro guardar una clave secreta en el navegador?

Solo si la clave se creó en ese navegador y aceptas que cualquier script de la página puede usarla. Para los datos que van a tu servidor, el navegador solo necesita claves públicas.

### ¿Por qué todas las llamadas fallan con ERR_PQC_WASM_UNAVAILABLE?

La página tiene una Content-Security-Policy que no deja arrancar WebAssembly. Añade `'wasm-unsafe-eval'` a `script-src`. Un navegador sin WebAssembly devuelve el mismo código.

### ¿Qué navegadores necesita?

Un navegador con WebAssembly y `DecompressionStream`. MDN indica que `DecompressionStream` está en Chrome desde la versión 80, en Firefox desde la 113 y en Safari desde la 16.4. Las pruebas de la librería se ejecutan en Chromium, Firefox y WebKit.

### ¿Qué pasa si importo "pqc-vault" en un componente por error?

El bundle se compila igual. En el navegador, las funciones de esa entrada fallan con `ERR_PQC_UNSUPPORTED` y un mensaje que te dice que importes `pqc-vault/web`.

## Fuentes {#sources}

- [Proyecto de ejemplo: examples/react](https://github.com/cjmont/pqc-vault/tree/main/examples/react), con los archivos de esta página y una prueba en un navegador real
- [pqc-vault en el navegador]({{page:browser-guide}}): la entrada web, su carga, sus errores y sus límites
- [Documentación de pqc-vault]({{page:index}}): la API completa, los tamaños y los códigos de error
- React, [You Might Not Need an Effect](https://react.dev/learn/you-might-not-need-an-effect)
- React, [useActionState](https://react.dev/reference/react/useActionState) y [form](https://react.dev/reference/react-dom/components/form)
- React, [StrictMode](https://react.dev/reference/react/StrictMode)
- Vite, [Env Variables and Modes](https://vite.dev/guide/env-and-mode)
- MDN, [Content-Security-Policy: script-src](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src)
- MDN, [DecompressionStream](https://developer.mozilla.org/en-US/docs/Web/API/DecompressionStream)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
