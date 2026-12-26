---
key: browser-guide
slug: encriptacion-postcuantica-navegador
headline: Encriptación postcuántica en el navegador con JavaScript y WebAssembly
title: Encriptación postcuántica en el navegador: guía JavaScript
description: Cifra y verifica en el navegador con criptografía postcuántica. ML-KEM-768 y ML-DSA-65 como WebAssembly, sin configuración, para React, Angular, Vue o JavaScript.
tagline: ML-KEM y ML-DSA en una página web: un import, ninguna configuración y los mismos bytes que en el servidor.
about: WebAssembly | https://en.wikipedia.org/wiki/WebAssembly
---

## Qué es {#what}

`pqc-vault/web` es la entrada para navegador del paquete npm pqc-vault. Cifra con X25519 y ML-KEM-768 a la vez y firma con Ed25519 y ML-DSA-65 a la vez, la misma construcción híbrida que los paquetes de Node.js, Python, Java y Rust. Es el mismo código Rust, compilado a WebAssembly.

La API Web Crypto de los navegadores está incorporando ML-KEM y ML-DSA, y todavía no en todos. En las pruebas de esta librería, Chromium 161 crea claves ML-KEM-768 y ML-DSA-65 con `crypto.subtle`, y Firefox 162 y WebKit 27.2 responden que la operación no está soportada. Una página que tiene que funcionar en todos los navegadores trae su propia implementación. Esta entrada es eso, con tres propiedades: nada que configurar, la misma API que en el servidor y los mismos bytes, de modo que lo que sella una página lo abre un servidor.

## Instalación y primer ejemplo {#install}

```bash
npm install pqc-vault
```

Importa desde `pqc-vault/web`. Todas las funciones son asíncronas y trabajan con `Uint8Array`:

```js
import { generateKeypair, open, seal } from "pqc-vault/web";

const { publicKey, secretKey } = await generateKeypair();
console.log(publicKey.length, secretKey.length); // 1222 2438

const texto = new TextEncoder().encode("IBAN ES91 2100 0418 4502 0005 1332");
const aad = new TextEncoder().encode("clientes/842");

const sellado = await seal(texto, publicKey, { aad });
console.log(sellado.length - texto.length); // 1155

const abierto = await open(sellado, secretKey, { aad });
console.log(new TextDecoder().decode(abierto)); // IBAN ES91 2100 0418 4502 0005 1332
```

El ejemplo crea las dos claves en el mismo sitio para enseñar las llamadas. En una página real la clave secreta se queda en el servidor: mira [qué cambia en un navegador](#security). El mismo archivo se ejecuta en un navegador, en un web worker y en Node.js 20 o posterior.

## Dos entradas, un formato {#entries}

| | `pqc-vault` | `pqc-vault/web` |
| --- | --- | --- |
| Dónde se ejecuta | Node.js 20 y posteriores | Navegadores, web workers, Node.js |
| Qué es | Un módulo nativo | WebAssembly dentro del módulo de JavaScript |
| Devuelve | `Buffer` | `Uint8Array` |
| Acepta | `Buffer` o `Uint8Array` | `Uint8Array` |
| Funciones, opciones y códigos de error | Los mismos | Los mismos |
| Mensajes sellados, claves y firmas | Los mismos bytes | Los mismos bytes |

Un servidor sella con la entrada nativa y una página abre con la entrada web, o al revés:

```js
import { generateKeypair, seal } from "pqc-vault";
import { open } from "pqc-vault/web";

const { publicKey, secretKey } = await generateKeypair();
const sellado = await seal(Buffer.from("desde el servidor"), publicKey);

const abierto = await open(sellado, secretKey);
console.log(abierto instanceof Uint8Array, Buffer.isBuffer(abierto)); // true false
console.log(new TextDecoder().decode(abierto)); // desde el servidor
```

Las dos entradas tienen nombres distintos a propósito. Si un bundle para el navegador importa `pqc-vault`, se compila, y las funciones fallan con `ERR_PQC_UNSUPPORTED` y un mensaje que nombra `pqc-vault/web`. No se intercambian en silencio porque `Buffer` y `Uint8Array` se comportan distinto, por ejemplo en `toString()`.

## Texto, base64 y bytes {#bytes}

Un navegador no tiene `Buffer`. El texto se convierte en bytes con `TextEncoder` y vuelve con `TextDecoder`. Para guardar una clave o un mensaje sellado como texto, estas dos funciones convierten a base64 y de vuelta en todos los navegadores:

```js
import { generateKeypair, publicKeyFromSecret } from "pqc-vault/web";

const toBase64 = (bytes) => btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""));
const fromBase64 = (text) => Uint8Array.from(atob(text), (char) => char.charCodeAt(0));

const { publicKey, secretKey } = await generateKeypair();
const guardada = toBase64(secretKey);
console.log(guardada.length); // 3252

// La clave pública siempre se puede recalcular a partir de la clave secreta.
const otraVez = await publicKeyFromSecret(fromBase64(guardada));
console.log(toBase64(otraVez) === toBase64(publicKey)); // true
```

Para enviar bytes sellados, pásalos a `fetch` como cuerpo con el tipo de contenido `application/octet-stream`. Para recibirlos, lee la respuesta con `arrayBuffer()` y envuélvela en un `Uint8Array`.

## Firmar y verificar {#sign}

Lo habitual es que una página verifique: un recibo, una configuración firmada, una descarga. El contexto dice para qué es la firma, y una firma hecha para un contexto no se verifica con otro.

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault/web";

const { publicKey, secretKey } = await generateSigningKeypair();
const mensaje = new TextEncoder().encode("versión 4.2.0");
const contexto = new TextEncoder().encode("ejemplo/versiones/v1");

const firma = await sign(mensaje, secretKey, { context: contexto });
console.log(firma.length); // 3379

console.log(await verify(mensaje, firma, publicKey, { context: contexto })); // true
console.log(await verify(mensaje, firma, publicKey)); // false
```

`verify` se resuelve con `false` cuando una firma no se verifica. No lanza una excepción, así que lee su resultado.

## Cómo se carga {#loading}

No hay ningún `init()` que llamar ni ningún archivo `.wasm` que servir. El WebAssembly está dentro del módulo de JavaScript, comprimido. La primera llamada lo descomprime con `DecompressionStream`, lo compila y lo ejecuta. Las siguientes lo reutilizan.

- **Sin configuración del empaquetador.** Se compiló y se ejecutó con Vite 8, Next.js 16 (Turbopack y webpack) y Angular 22 con sus ajustes por defecto.
- **Cárgalo de forma diferida.** Usa `import("pqc-vault/web")` dentro de la función que lo necesita y el empaquetador crea un chunk propio, de 291 KB (214 KB con gzip), que la página descarga en el primer uso.
- **Web workers.** Impórtalo en un worker de la misma manera. Las pruebas ejecutan toda la batería dentro de uno.
- **Content-Security-Policy.** Una página con una política `script-src` necesita `'wasm-unsafe-eval'` en ella. Ese valor permite WebAssembly y no permite `eval()`.

La política que usan las pruebas:

```text
Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none'
```

## Errores {#errors}

Cada fallo es un `PqcVaultError` con un `code` estable y un mensaje fijo que nunca contiene claves ni datos.

```js
import { generateKeypair, open, PqcVaultError, seal } from "pqc-vault/web";

const { publicKey, secretKey } = await generateKeypair();
const texto = new TextEncoder().encode("hola");
const sellado = await seal(texto, publicKey, { aad: new TextEncoder().encode("clientes/842") });

try {
  await open(sellado, secretKey, { aad: new TextEncoder().encode("clientes/843") });
} catch (error) {
  console.log(error instanceof PqcVaultError, error.code); // true ERR_PQC_DECRYPTION_FAILED
}

try {
  await open(new Uint8Array(2000), secretKey);
} catch (error) {
  console.log(error.code); // ERR_PQC_INVALID_CIPHERTEXT
}
```

Los códigos son los de la entrada de Node.js, más uno que solo puede dar un navegador:

| Código | Cuándo |
| --- | --- |
| `ERR_PQC_INVALID_ARGUMENT` | Un argumento tiene un tipo equivocado, por ejemplo una cadena donde se esperan bytes |
| `ERR_PQC_INVALID_KEY` | Los bytes no son una clave del tipo esperado |
| `ERR_PQC_INVALID_CIPHERTEXT` | Los bytes no son un mensaje sellado |
| `ERR_PQC_DECRYPTION_FAILED` | Clave equivocada, mensaje modificado o datos asociados distintos |
| `ERR_PQC_WASM_UNAVAILABLE` | WebAssembly no pudo arrancar: la política de la página lo prohíbe o el navegador no lo tiene. Una llamada posterior lo vuelve a intentar |
| `ERR_PQC_INTERNAL` | Un fallo inesperado dentro de la librería. La siguiente llamada se ejecuta en una instancia nueva |

## Qué cambia en un navegador {#security}

La criptografía es la misma que en el servidor. El sitio no. Una página ejecuta código que llega de la red, junto a otros scripts, en una máquina que no controlas.

- **Distribuye solo claves públicas.** Una página cifra hacia la clave pública del servidor y verifica las firmas del servidor. Las claves secretas se quedan en el servidor.
- **Todo lo que tiene la página lo pueden leer sus scripts.** Eso incluye las claves en memoria, en `localStorage` y en IndexedDB. Si una página tiene que descifrar, crea su clave allí con `generateKeypair()` y acepta ese límite.
- **La clave llega con el código.** Quien pueda cambiar los archivos que sirves puede cambiar la clave pública. Esto protege un mensaje de lo que hay entre la página y el servicio que lo abre, y no de ese servicio ni de quien controle la página.
- **Sellar no es autenticar.** Cualquiera puede sellar un mensaje hacia una clave pública. Autentica a los usuarios como siempre.
- **No sustituye a HTTPS.** TLS autentica al servidor que entrega la página.

Dentro de la librería, las claves secretas y el texto sin cifrar se borran de la memoria de WebAssembly al terminar cada llamada. Lo que el motor de JavaScript haga con sus propias copias queda fuera de su alcance.

## Tamaño y velocidad {#performance}

Medido con pqc-vault {{version}} en un ordenador de sobremesa. Los tiempos cambian con la máquina.

| | Medido |
| --- | --- |
| Módulo WebAssembly | 660 KB, 206 KB con gzip |
| Chunk de la librería en un bundle | 291 KB, 214 KB con gzip |
| Primera llamada en una página nueva | 15 ms en Chromium 161, 16 ms en Firefox 162, 59 ms en WebKit 27.2 |
| `seal` u `open` de 1 KiB | menos de medio milisegundo |
| `sign` de 1 KiB, como WebAssembly en Node.js | 1,3 ms |
| `verify` de 1 KiB, como WebAssembly en Node.js | 0,4 ms |

En un servidor se usa la entrada nativa. La entrada web también se ejecuta en Node.js, que es como corre la mayoría de sus pruebas, y está pensada para los sitios donde no se puede cargar un módulo nativo.

## Frameworks {#frameworks}

Cada uno de estos tutoriales construye el mismo formulario, sellado en la página y abierto en el servidor, a partir de un proyecto de ejemplo con una prueba en un navegador real:

- [React con Vite]({{page:react-tutorial}}): una acción de formulario con `useActionState` y las reglas para usarlo de forma segura
- [Next.js]({{page:nextjs-tutorial}}): un componente de cliente que sella, un Route Handler que abre y una política con nonces
- [Angular]({{page:angular-tutorial}}): un servicio, signals y `HttpClient` con cuerpos binarios

Nada de la librería depende de un framework. Con JavaScript sin framework, Vue o Svelte, impórtala en el módulo que maneja el formulario.

## Preguntas frecuentes {#faq}

### ¿Puedo usar ML-KEM en el navegador?

Sí. `pqc-vault/web` da a una página web cifrado híbrido con X25519 y ML-KEM-768, como WebAssembly. Llama a `seal(datos, clavePublica)` para cifrar y a `open(sellado, claveSecreta)` para descifrar.

### ¿La API Web Crypto soporta algoritmos postcuánticos?

En algunos navegadores. MDN indica que ML-KEM está en `crypto.subtle` en Chrome desde la versión 155. En las pruebas de esta librería, Chromium 161 crea claves ML-KEM-768 y ML-DSA-65, y Firefox 162 y WebKit 27.2 responden que la operación no está soportada. Una página que tiene que funcionar en todos los navegadores sigue necesitando una librería.

### ¿Tengo que servir un archivo .wasm o llamar a init()?

No. El WebAssembly está dentro del módulo de JavaScript y arranca en la primera llamada. No hay ningún archivo que copiar ni ningún plugin del empaquetador.

### ¿La criptografía en WebAssembly es segura frente a ataques de tiempo?

Tiene menos garantías que el código nativo. Las librerías que hay debajo están escritas para evitar tiempos que dependan de los secretos, pero cada navegador vuelve a compilar el WebAssembly y nadie comprueba el resultado. Una página, además, comparte la máquina con otras páginas. Es un motivo más para usar el navegador para cifrar y verificar con claves públicas, donde no hay ningún secreto que filtrar.

### ¿Basta Web Crypto con ML-KEM para cifrar datos?

Da la primitiva. Para cifrar datos todavía hay que combinar ML-KEM con un intercambio clásico, derivar la clave, dar formato al mensaje y validar las entradas. pqc-vault es esa construcción, y escribe el mismo formato en el navegador y en el servidor.

### ¿Puede una página descifrar lo que cifró un servidor?

Sí. Los bytes son los mismos en todos los paquetes de pqc-vault: Node.js, el navegador, Python, Java y Rust leen los mensajes sellados y las firmas de los demás.

### ¿Qué navegadores necesita?

Un navegador con WebAssembly y `DecompressionStream`. MDN indica que `DecompressionStream` está en Chrome desde la versión 80, en Firefox desde la 113 y en Safari desde la 16.4. Las pruebas se ejecutan en Chromium, Firefox y WebKit.

## Fuentes {#sources}

- [Documentación de pqc-vault]({{page:index}}): la API completa, los tamaños y los códigos de error
- [pqc-vault en npm](https://www.npmjs.com/package/pqc-vault)
- [Proyectos de ejemplo](https://github.com/cjmont/pqc-vault/tree/main/examples) para React, Next.js y Angular
- MDN, [WebAssembly](https://developer.mozilla.org/en-US/docs/WebAssembly)
- MDN, [Content-Security-Policy: script-src](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src)
- MDN, [DecompressionStream](https://developer.mozilla.org/en-US/docs/Web/API/DecompressionStream)
- MDN, [SubtleCrypto](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- NIST, [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
