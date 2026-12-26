---
key: nextjs-tutorial
slug: encriptacion-postcuantica-nextjs
sample: examples/nextjs
headline: Encriptación postcuántica en Next.js: sellar en el navegador, abrir en un Route Handler
title: Encriptación postcuántica en Next.js: tutorial App Router
description: Encriptación postcuántica en Next.js con App Router. Un componente de cliente sella un formulario con ML-KEM-768 y un Route Handler lo abre, en un proyecto que funciona.
tagline: Qué parte de una aplicación Next.js cifra, qué parte descifra y los tres ajustes que hacen que compile.
about: Next.js | https://en.wikipedia.org/wiki/Next.js
---

## Qué vas a construir {#goal}

Una aplicación Next.js con App Router en la que un formulario se cifra dentro del navegador y lo abre un Route Handler. El componente de cliente sella el texto con la clave pública del servidor antes de hacer ninguna petición. El Route Handler lo abre con una clave secreta que solo existe en el proceso del servidor, y responde con un recibo firmado que la página verifica.

El cifrado es postcuántico híbrido: X25519 y ML-KEM-768 acuerdan la clave y AES-256-GCM cifra el texto. Cada archivo de esta página forma parte de un [proyecto de ejemplo del repositorio](https://github.com/cjmont/pqc-vault/tree/main/examples/nextjs), hecho con Next.js 16.5 y React 19.3, con una prueba que maneja la compilación de producción y el servidor de desarrollo en un navegador real.

## Dónde se ejecuta cada parte {#where}

pqc-vault tiene dos entradas, y una aplicación Next.js usa las dos. Escriben los mismos bytes.

| Código | Dónde se ejecuta | Qué importa | Qué guarda |
| --- | --- | --- | --- |
| Componente de cliente y su acción de formulario | El navegador | `pqc-vault/web` (WebAssembly) | Claves públicas |
| Route Handler, componente de servidor, función de servidor | Node.js | `pqc-vault` (módulo nativo) | Claves secretas |

La regla que sale de la tabla: sellar en el navegador, abrir en el servidor. Sellar dentro de una función de servidor llegaría tarde para este propósito, porque los argumentos de una función de servidor viajan primero al servidor, así que el texto saldría del navegador sin cifrar dentro del TLS.

## Paso 1: instalar y configurar {#install}

```bash
npm install pqc-vault server-only
```

La entrada de servidor carga un módulo nativo, y hay que decirle a Next.js que no lo empaquete. Sin este ajuste, la compilación de una ruta que importa `pqc-vault` falla, con Turbopack y con webpack.

```ts
import type { NextConfig } from "next";

const config: NextConfig = {
  // "pqc-vault" carga un módulo nativo. Se carga desde node_modules al
  // ejecutarse, en lugar de copiarse al bundle del servidor.
  serverExternalPackages: ["pqc-vault"],
};

export default config;
```

La entrada de navegador, `pqc-vault/web`, no necesita ningún ajuste. El WebAssembly viaja dentro del módulo de JavaScript y arranca en la primera llamada.

## Paso 2: crear las claves {#keys}

Dos pares de claves, creados una sola vez por un script. Un par cifra y el otro firma recibos. El script escribe `.env.local`:

```mjs
import { existsSync, writeFileSync } from "node:fs";

import { generateKeypair, generateSigningKeypair } from "pqc-vault";

if (existsSync(".env.local")) {
  console.error(".env.local already exists: delete it to make new keys (what was sealed to the old ones stays sealed)");
  process.exit(1);
}

const vault = await generateKeypair();
const receipt = await generateSigningKeypair();

writeFileSync(
  ".env.local",
  [
    `NEXT_PUBLIC_VAULT_PUBLIC_KEY=${vault.publicKey.toString("base64")}`,
    `NEXT_PUBLIC_RECEIPT_PUBLIC_KEY=${receipt.publicKey.toString("base64")}`,
    `VAULT_SECRET_KEY=${vault.secretKey.toString("base64")}`,
    `RECEIPT_SECRET_KEY=${receipt.secretKey.toString("base64")}`,
    "",
  ].join("\n"),
  { mode: 0o600 },
);
console.log("wrote .env.local: two public keys for the browser, two secret keys for the server");
```

El prefijo es la frontera. Next.js escribe el valor de una variable `NEXT_PUBLIC_` en el bundle del navegador al compilar. Una variable sin el prefijo solo existe en el proceso del servidor. Las dos claves públicas llevan el prefijo y las dos claves secretas no. En producción las claves secretas salen del gestor de secretos de tu plataforma, y `.env.local` se queda fuera del repositorio.

Los dos lados tienen que coincidir en para qué son un mensaje y un recibo. Un módulo sin claves guarda esos dos valores, y los dos lados lo importan:

```ts
// Para qué son un mensaje sellado y un recibo. El navegador y el servidor usan
// los mismos bytes: un mensaje sellado para este formulario no se abre en
// ningún otro sitio, y una firma hecha como recibo no se verifica como otra cosa.
const encoder = new TextEncoder();

export const PURPOSE = encoder.encode("example/contact-form/v1");
export const RECEIPT = encoder.encode("example/receipt/v1");
```

## Paso 3: sellar en un componente de cliente {#client}

Un módulo guarda lo que el navegador hace con pqc-vault. Importa `pqc-vault/web` y lee las dos claves públicas.

```ts
// Todo lo que el navegador hace con pqc-vault. Los componentes de cliente
// llaman a estas dos funciones y nunca tocan una clave.
//
// El import es "pqc-vault/web": WebAssembly, igual en el navegador y en el
// renderizado en servidor de un componente de cliente. "pqc-vault" es la
// versión nativa y va en lib/vault-server.ts.
import type { Bytes } from "pqc-vault/web";

import { PURPOSE, RECEIPT } from "./purposes";

// Claves públicas. Next.js escribe los valores NEXT_PUBLIC_ en el bundle al
// compilar, así que la página confía en ellas tanto como en su propio código.
const VAULT_PUBLIC_KEY = fromBase64(process.env.NEXT_PUBLIC_VAULT_PUBLIC_KEY ?? "");
const RECEIPT_PUBLIC_KEY = fromBase64(process.env.NEXT_PUBLIC_RECEIPT_PUBLIC_KEY ?? "");

// Se carga en el primer uso: el WebAssembly queda fuera de la primera carga.
const vault = () => import("pqc-vault/web");

function fromBase64(text: string): Uint8Array {
  return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}

/** Cifra `message` para que solo el servidor pueda leerlo. */
export async function sealForServer(message: string): Promise<Bytes> {
  const { seal } = await vault();
  return seal(new TextEncoder().encode(message), VAULT_PUBLIC_KEY, { aad: PURPOSE });
}

/** Si `receipt` es la firma del servidor sobre exactamente estos bytes sellados. */
export async function isReceiptFor(sealed: Uint8Array, receipt: Uint8Array): Promise<boolean> {
  const { verify } = await vault();
  return verify(sealed, receipt, RECEIPT_PUBLIC_KEY, { context: RECEIPT });
}
```

El componente es un componente de cliente. La `action` de su formulario es una función del navegador, sin `"use server"`, así que React la ejecuta en la página con los campos del formulario:

```tsx
"use client";

import { useActionState } from "react";

import { isReceiptFor, sealForServer } from "@/lib/vault-client";

type State =
  | { status: "idle" }
  | { status: "delivered"; bytes: number }
  | { status: "failed"; reason: string };

// Una acción de formulario: React la llama al enviar, con los campos del
// formulario. El cifrado lo causa el usuario al pulsar el botón, así que va
// aquí y no en un Efecto. Se ejecuta en el navegador: el texto se sella antes
// de salir de la página.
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

La página es un componente de servidor que renderiza `<SecureForm />`. Next.js también renderiza un componente de cliente en el servidor para el primer HTML. Aquí no hay problema: el módulo solo decodifica dos claves públicas al cargarse, y la acción se ejecuta cuando un usuario envía el formulario, cosa que ocurre en un navegador.

## Paso 4: abrir en un Route Handler {#server}

El módulo del servidor lee las claves secretas. `server-only` hace que la compilación falle si un componente de cliente llega a importarlo.

```ts
// Todo lo que el servidor hace con pqc-vault. Este módulo lee las claves
// secretas, así que nunca debe llegar al navegador: importarlo desde un
// componente de cliente hace fallar la compilación.
import "server-only";

import { open, publicKeyFromSecret, sign } from "pqc-vault";

import { PURPOSE, RECEIPT } from "./purposes";

// Sin prefijo NEXT_PUBLIC_: solo existen en el proceso del servidor.
const VAULT_SECRET_KEY = Buffer.from(process.env.VAULT_SECRET_KEY ?? "", "base64");
const RECEIPT_SECRET_KEY = Buffer.from(process.env.RECEIPT_SECRET_KEY ?? "", "base64");

// Se comprueba una vez, en el primer uso: cada clave secreta debe ser la
// pareja de la clave pública con la que se compiló el bundle del navegador.
const paired = Promise.all(
  [
    [VAULT_SECRET_KEY, process.env.NEXT_PUBLIC_VAULT_PUBLIC_KEY],
    [RECEIPT_SECRET_KEY, process.env.NEXT_PUBLIC_RECEIPT_PUBLIC_KEY],
  ].map(async ([secret, published]) => {
    const expected = (await publicKeyFromSecret(secret as Buffer)).toString("base64");
    if (expected !== published) throw new Error("a secret key does not pair with its public key");
  }),
);

/** Abre lo que selló el formulario. Falla si no se selló para este servidor y este formulario. */
export async function openMessage(sealed: Uint8Array): Promise<string> {
  await paired;
  return (await open(sealed, VAULT_SECRET_KEY, { aad: PURPOSE })).toString("utf8");
}

/** Una firma que dice: este servidor recibió exactamente estos bytes sellados. */
export async function receiptFor(sealed: Uint8Array): Promise<Buffer> {
  await paired;
  return sign(sealed, RECEIPT_SECRET_KEY, { context: RECEIPT });
}
```

El Route Handler recibe los bytes sellados, los abre y responde con el recibo:

```ts
import { PqcVaultError } from "pqc-vault";

import { openMessage, receiptFor } from "@/lib/vault-server";

const MAX_BODY = 64 * 1024;

export async function POST(request: Request) {
  const sealed = new Uint8Array(await request.arrayBuffer());
  if (sealed.length > MAX_BODY) return new Response(null, { status: 413 });

  let message: string;
  try {
    message = await openMessage(sealed);
  } catch (error) {
    // No se selló para este servidor, cambió por el camino o se selló para
    // otra cosa. No se distingue el motivo ni se devuelve.
    if (error instanceof PqcVaultError) return new Response(null, { status: 400 });
    throw error;
  }

  // Una aplicación real guarda o reenvía el mensaje aquí. El ejemplo solo dice
  // que pudo leerlo, y nunca registra lo que dice.
  console.log(`opened a message of ${Buffer.byteLength(message)} bytes`);

  return new Response(new Uint8Array(await receiptFor(sealed)), {
    headers: { "Content-Type": "application/octet-stream" },
  });
}
```

La clave pública es pública, así que cualquiera puede enviar un mensaje sellado a esta ruta. Autentica al usuario como en cualquier otra ruta y valida el contenido después de abrirlo.

## Paso 5: una Content-Security-Policy que permite WebAssembly {#csp}

Una página con una política `script-src` no puede arrancar WebAssembly salvo que la política diga `'wasm-unsafe-eval'`. Sin ese valor, todas las llamadas de `pqc-vault/web` fallan con el código `ERR_PQC_WASM_UNAVAILABLE`. El valor permite WebAssembly y no permite `eval()`.

El ejemplo usa el patrón de la guía de Next.js, un nonce por petición definido en `proxy.ts`, y añade ese único valor:

```ts
import { type NextRequest, NextResponse } from "next/server";

// La Content-Security-Policy de cada página, con un nonce nuevo por petición:
// el patrón de la guía de Next.js, más 'wasm-unsafe-eval', que es lo que deja
// a "pqc-vault/web" arrancar su WebAssembly. Solo permite WebAssembly; no
// vuelve a permitir eval().
export function proxy(request: NextRequest) {
  const nonce = Buffer.from(crypto.randomUUID()).toString("base64");
  const dev = process.env.NODE_ENV === "development";
  const policy = [
    "default-src 'self'",
    // React necesita eval() solo en desarrollo, para reconstruir las trazas del servidor.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic' 'wasm-unsafe-eval'${dev ? " 'unsafe-eval'" : ""}`,
    // La capa de desarrollo de Next.js añade estilos en línea propios.
    `style-src 'self' ${dev ? "'unsafe-inline'" : `'nonce-${nonce}'`}`,
    "img-src 'self' blob: data:",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");

  const headers = new Headers(request.headers);
  headers.set("x-nonce", nonce);
  headers.set("Content-Security-Policy", policy);

  const response = NextResponse.next({ request: { headers } });
  response.headers.set("Content-Security-Policy", policy);
  return response;
}

export const config = {
  // Solo las páginas: ni la API, ni los archivos estáticos, ni las precargas.
  matcher: [
    {
      source: "/((?!api|_next/static|_next/image|favicon.ico).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
```

Un nonce cambia con cada petición, así que las páginas tienen que renderizarse en cada petición. El layout lo pide:

```tsx
import type { Metadata } from "next";
import { connection } from "next/server";
import type { ReactNode } from "react";

export const metadata: Metadata = { title: "pqc-vault in Next.js" };

export default async function RootLayout({ children }: { children: ReactNode }) {
  // La política lleva un nonce que cambia con cada petición (proxy.ts), así
  // que las páginas se renderizan en cada petición: una página compilada una
  // sola vez llevaría uno caducado.
  await connection();
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
```

## Ejecutarlo {#run}

```bash
git clone https://github.com/cjmont/pqc-vault
cd pqc-vault/examples/nextjs
npm install
npm run keys
npm run build
npm start
```

Abre la dirección que imprime Next.js, escribe un mensaje y envíalo. La página responde con el número de bytes que viajaron, que es la longitud del texto más 1155, y dice que el recibo se verificó. `npm run dev` ejecuta la misma aplicación en desarrollo. `npm test` maneja las dos en Chromium con Playwright, y además comprueba que ninguna clave secreta aparece en nada de lo que descarga el navegador.

## Antes de producción {#production}

- **Las claves quedan fijadas al compilar.** `next build` escribe los valores `NEXT_PUBLIC_` en el bundle. Una clave pública nueva necesita una compilación nueva, y el servidor debe tener la clave secreta correspondiente cuando esa compilación se despliega.
- **Planifica la rotación.** Una página cargada antes de un despliegue sigue teniendo la clave pública anterior. Conserva la clave secreta anterior en el servidor durante un tiempo y envía un identificador de clave con cada mensaje.
- **Usa el entorno de ejecución de Node.js.** La entrada de servidor es un módulo nativo, así que se ejecuta donde se ejecuta Node.js. Las plataformas que ejecutan las rutas en otro entorno no pueden cargarla.
- **Deja las claves secretas solo en el servidor.** Nunca les pongas un nombre `NEXT_PUBLIC_`, y nunca devuelvas una desde un componente de servidor como prop de un componente de cliente.
- **Autentica y limita.** Un mensaje sellado no prueba quién lo envió. El ejemplo acepta 64 KiB como máximo.

## Preguntas frecuentes {#faq}

### ¿Cómo uso encriptación postcuántica en Next.js?

Instala `pqc-vault`, añádelo a `serverExternalPackages`, sella en un componente de cliente con `pqc-vault/web` y abre en un Route Handler con `pqc-vault`. La clave pública va en una variable `NEXT_PUBLIC_` y la clave secreta en una variable sin ese prefijo.

### ¿Por qué falla la compilación cuando una ruta importa pqc-vault?

La entrada de servidor carga un módulo nativo, que un empaquetador no puede copiar al bundle del servidor. Añade `serverExternalPackages: ["pqc-vault"]` a `next.config.ts` y Next.js carga el paquete desde `node_modules` al ejecutarse.

### ¿Puedo cifrar en una Server Action?

Puedes, y protege los datos a partir de ese punto, por ejemplo antes de guardarlos. No protege el texto en su camino al servidor, porque los argumentos de una función de servidor se envían al servidor antes de que tu código se ejecute. Para sellar antes de que el texto salga del navegador, el código tiene que ejecutarse en el navegador.

### ¿Qué entrada importo en un componente de cliente?

`pqc-vault/web`. Si un componente de cliente importa `pqc-vault` por error, la aplicación se compila igual, y en el navegador las funciones fallan con `ERR_PQC_UNSUPPORTED` y un mensaje que nombra `pqc-vault/web`.

### ¿Funciona con Turbopack y con webpack?

Sí. El ejemplo se compiló y se ejecutó con los dos. La entrada de navegador no necesita ningún loader ni plugin en ninguno.

### ¿Por qué todas las llamadas fallan con ERR_PQC_WASM_UNAVAILABLE?

La Content-Security-Policy de la página no permite WebAssembly. Añade `'wasm-unsafe-eval'` a `script-src`, como hace el `proxy.ts` de esta página.

## Fuentes {#sources}

- [Proyecto de ejemplo: examples/nextjs](https://github.com/cjmont/pqc-vault/tree/main/examples/nextjs), con los archivos de esta página y una prueba en un navegador real
- [Encriptación postcuántica en React]({{page:react-tutorial}}): el componente en detalle y las reglas para usarlo de forma segura
- [pqc-vault en el navegador]({{page:browser-guide}}): la entrada web, su carga, sus errores y sus límites
- Next.js, [serverExternalPackages](https://nextjs.org/docs/app/api-reference/config/next-config-js/serverExternalPackages)
- Next.js, [Content Security Policy](https://nextjs.org/docs/app/guides/content-security-policy) y [proxy.js](https://nextjs.org/docs/app/api-reference/file-conventions/proxy)
- Next.js, [Environment Variables](https://nextjs.org/docs/app/guides/environment-variables) y [Data Security](https://nextjs.org/docs/app/guides/data-security)
- React, [Server Functions](https://react.dev/reference/rsc/use-server)
- MDN, [Content-Security-Policy: script-src](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
