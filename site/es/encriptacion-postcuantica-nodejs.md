---
key: node-tutorial
slug: encriptacion-postcuantica-nodejs
headline: Encriptación postcuántica en Node.js: tutorial paso a paso
title: Encriptación postcuántica en Node.js: tutorial paso a paso
description: Cifra y firma datos en Node.js con criptografía postcuántica: instala pqc-vault, crea claves, sella un registro con ML-KEM-768 y firma con ML-DSA-65.
tagline: De un proyecto vacío a registros cifrados y mensajes firmados, con código que puedes pegar y ejecutar.
about: Node.js | https://en.wikipedia.org/wiki/Node.js
---

## Qué vas a construir {#goal}

Un pequeño programa de Node.js que cifra un registro para que solo quien tiene una clave secreta pueda leerlo, rechaza un registro que se ha movido o modificado, y firma un mensaje. El cifrado es postcuántico híbrido: X25519 y ML-KEM-768 acuerdan la clave, y AES-256-GCM cifra los datos. Necesitas Node.js 20 o posterior.

## Paso 1: instalar {#install}

```bash
npm install pqc-vault
```

El paquete trae binarios precompilados para Linux, macOS y Windows en x64 y arm64, así que no se compila nada durante la instalación. Funciona con `import` y con `require`, e incluye tipos de TypeScript. El mismo paquete también se ejecuta en una página web, como WebAssembly: mira [pqc-vault en el navegador]({{page:browser-guide}}).

## Paso 2: crear un par de claves {#keys}

Un par de claves tiene una clave pública, que cifra, y una clave secreta, que descifra. Créalo una vez y guarda las dos mitades en sitios distintos.

```js
import { generateKeypair, publicKeyFromSecret } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();
console.log(publicKey.length, secretKey.length); // 1222 2438

// Las claves son Buffers. Guárdalas como texto base64, por ejemplo en un gestor de secretos.
const guardada = secretKey.toString("base64");
const recuperada = Buffer.from(guardada, "base64");

// La clave pública siempre se puede recalcular a partir de la clave secreta.
console.log((await publicKeyFromSecret(recuperada)).equals(publicKey)); // true
```

Entrega la clave pública a todos los servicios que escriben datos. Guarda la clave secreta solo donde se leen los datos, en un gestor de secretos o un servicio de gestión de claves, y nunca en el repositorio.

## Paso 3: cifrar y descifrar un registro {#encrypt}

`seal` cifra hacia la clave pública y `open` descifra con la clave secreta. Los datos asociados dicen a qué sitio pertenece el registro. No se guardan en el resultado, pero el registro solo se abre con el mismo valor.

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

const registro = Buffer.from(JSON.stringify({ nombre: "Ada Lovelace", iban: "ES9121000418450200051332" }));
const aad = Buffer.from("clientes/842");

const sellado = await seal(registro, publicKey, { aad });
console.log(sellado.length - registro.length); // 1155

// Guarda `sellado` en una columna binaria, o como texto base64.
const abierto = await open(sellado, secretKey, { aad });
console.log(JSON.parse(abierto.toString()).nombre); // Ada Lovelace
```

## Paso 4: gestionar los fallos {#errors}

Cada fallo es un `PqcVaultError` con un `code` estable. `open` informa del mismo código para una clave equivocada, un mensaje modificado y unos datos asociados distintos, así que un atacante no aprende nada de la diferencia.

```js
import { generateKeypair, seal, open, PqcVaultError } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();
const sellado = await seal(Buffer.from("saldo 1250,00"), publicKey, { aad: Buffer.from("cuentas/7") });

try {
  // El registro se copió a otra cuenta.
  await open(sellado, secretKey, { aad: Buffer.from("cuentas/8") });
} catch (error) {
  if (error instanceof PqcVaultError && error.code === "ERR_PQC_DECRYPTION_FAILED") {
    console.log("rechazado"); // rechazado
  } else {
    throw error;
  }
}
```

## Paso 5: firmar y verificar {#sign}

Las firmas usan un par de claves aparte. También son híbridas: Ed25519 y ML-DSA-65, y las dos deben verificarse.

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault";

const { publicKey, secretKey } = await generateSigningKeypair();
const mensaje = Buffer.from(JSON.stringify({ evento: "pago.aprobado", id: "po_3301" }));

const firma = await sign(mensaje, secretKey, { context: Buffer.from("webhook") });

const valida = await verify(mensaje, firma, publicKey, { context: Buffer.from("webhook") });
console.log(valida); // true
```

`verify` se resuelve a `false` cuando una firma no se verifica. No lanza una excepción, así que comprueba su resultado.

## ¿Y node:crypto? {#builtin}

Las versiones recientes de Node.js incluyen ML-DSA (desde la 24.6) y ML-KEM (desde la 24.7) en `node:crypto`, cuando Node.js está compilado con OpenSSL 3.5. Eso te da las primitivas. Para cifrar datos con ellas todavía tienes que combinar ML-KEM con un intercambio clásico, derivar la clave, dar formato al mensaje y validar las entradas por tu cuenta.

pqc-vault hace esa construcción por ti, funciona en Node.js 20 y posteriores, y escribe el mismo formato desde Rust.

## Antes de pasar a producción {#production}

- **Separa las claves.** Los servicios que solo escriben datos necesitan la clave pública. Solo el servicio que lee tiene la clave secreta.
- **Pon nombre a tus claves.** Guarda un identificador de clave junto a cada registro sellado, para poder rotar las claves.
- **Liga los registros a su sitio.** Usa los datos asociados para el inquilino, la tabla y la fila.
- **Ten en cuenta los tamaños.** Un registro sellado ocupa 1155 bytes más que los datos, y una firma ocupa 3379 bytes.
- **No registres secretos.** Nunca escribas claves secretas ni datos descifrados en los registros de actividad.

## Preguntas frecuentes {#faq}

### ¿Node.js admite criptografía postcuántica?

Sí, de dos formas. Las versiones recientes incluyen ML-KEM y ML-DSA en `node:crypto`, como primitivas. Librerías como pqc-vault ofrecen una construcción completa de cifrado y firma en Node.js 20 y posteriores.

### ¿Qué versiones de Node.js admite pqc-vault?

Node.js 20 y posteriores, en Linux (glibc y musl), macOS y Windows, en x64 y arm64. Se incluyen binarios precompilados para esas ocho plataformas.

### ¿Puedo usarlo con TypeScript y CommonJS?

Sí. El paquete incluye declaraciones de tipos y funciona tanto con `import` como con `require`.

### ¿Cómo guardo las claves y los datos sellados?

Las claves y los mensajes sellados son bytes. Guárdalos en columnas binarias o como texto base64. Mantén las claves secretas en un gestor de secretos o en un servicio de gestión de claves.

### ¿Los datos están a salvo frente a las computadoras cuánticas?

La clave se acuerda con X25519 y ML-KEM-768 a la vez, y no se conoce ningún ataque cuántico contra ML-KEM-768. Un atacante tiene que romper los dos para leer los datos.

## Fuentes {#sources}

- [Documentación de pqc-vault]({{page:index}}): la API completa, los tamaños y los códigos de error
- [pqc-vault en npm](https://www.npmjs.com/package/pqc-vault)
- Node.js, [documentación de Crypto](https://nodejs.org/api/crypto.html) (en inglés)
- NIST, [FIPS 203: estándar del mecanismo de encapsulación de claves basado en retículos modulares](https://csrc.nist.gov/pubs/fips/203/final) (en inglés)
- NIST, [FIPS 204: estándar de firma digital basado en retículos modulares](https://csrc.nist.gov/pubs/fips/204/final) (en inglés)
