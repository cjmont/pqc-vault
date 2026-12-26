---
key: index
headline: pqc-vault
title: pqc-vault: cifrado post-cuántico para Node.js, Python, Java y Rust
description: Librería de código abierto que cifra con X25519 + ML-KEM-768 y firma con Ed25519 + ML-DSA-65. Una API pequeña para Node.js, el navegador, Python, Java y Rust, sobre libcrux.
tagline: Cifrado y firmas post-cuánticas híbridas para Node.js, el navegador, Python, Java y Rust.
---

## ¿Qué es pqc-vault? {#what}

pqc-vault es una librería de código abierto para Node.js, el navegador, Python, Java y Rust que cifra y firma datos con un algoritmo clásico y uno post-cuántico a la vez. Un atacante tiene que romper **los dos** algoritmos de cada pareja. Protege hoy los datos frente a "capturar ahora, descifrar después" (harvest now, decrypt later): tráfico y archivos que se graban ahora para descifrarlos cuando exista un ordenador cuántico.

| | Clásico | Post-cuántico | Se combinan con |
| --- | --- | --- | --- |
| Cifrado (`seal` / `open`) | X25519 | ML-KEM-768 | HKDF-SHA256 y después AES-256-GCM |
| Firmas (`sign` / `verify`) | Ed25519 | ML-DSA-65 | las dos firmas deben verificar |

- **Versión actual:** {{version}} ({{date}}), el mismo número en npm, PyPI, Maven Central y crates.io.
- **Licencia:** Apache-2.0. Uso libre, también comercial.
- **Entornos:** Node.js 20 o superior (ESM y CommonJS, con tipos de TypeScript), navegadores como WebAssembly (`pqc-vault/web`), Python 3.9 o superior, Java 8 o superior y Rust 1.89 o superior.
- **Estándares:** ML-KEM-768 está especificado en [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) y ML-DSA-65 en [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). El NIST sitúa ambos conjuntos de parámetros en la categoría de seguridad 3.
- **Backend:** ML-KEM y ML-DSA vienen de [libcrux](https://github.com/cryspen/libcrux), que está formalmente verificado. pqc-vault no implementa a mano ninguna primitiva criptográfica.
- **Código:** [github.com/cjmont/pqc-vault](https://github.com/cjmont/pqc-vault). Paquetes en [npm](https://www.npmjs.com/package/pqc-vault), [PyPI](https://pypi.org/project/pqc-vault/), [Maven Central](https://central.sonatype.com/artifact/io.github.cjmont/pqc-vault) y [crates.io](https://crates.io/crates/pqc-vault).

Un ordenador cuántico que ejecute el algoritmo de Shor rompe X25519 y Ed25519. Contra ML-KEM y ML-DSA no se conoce ningún ataque cuántico de ese tipo. La mitad clásica se mantiene por si los esquemas basados en retículos, más recientes, resultan más débiles de lo esperado.

## Instalación {#install}

```bash
npm install pqc-vault      # Node.js 20 o superior
pip install pqc-vault      # Python 3.9 o superior
cargo add pqc-vault        # Rust 1.89 o superior
```

Para Java 8 o superior, añade la dependencia desde Maven Central:

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>{{version}}</version>
</dependency>
```

`npm install`, `pip install` y la dependencia de Java no compilan nada. Se publican binarios precompilados para ocho plataformas:

| | x64 | arm64 |
| --- | --- | --- |
| Linux (glibc 2.17 o superior) | sí | sí |
| Linux (musl, Alpine) | sí | sí |
| macOS | sí (Intel) | sí (Apple silicon) |
| Windows | sí | sí |

## Cifrar y descifrar en Node.js {#encrypt}

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

const registro = Buffer.from(JSON.stringify({ iban: "ES91...", dni: "12345678Z" }));

const cifrado = await seal(registro, publicKey); // se puede guardar o enviar
const recuperado = await open(cifrado, secretKey); // solo lo abre la clave secreta

console.log(JSON.parse(recuperado.toString()));
```

`seal` solo necesita la clave pública, así que los servidores que cifran nunca tienen la clave que descifra. Un mensaje cifrado ocupa 1155 bytes más que los datos.

### Atar un mensaje a su lugar con datos asociados

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();
const datos = Buffer.from("titular: Ada Lovelace");

const aad = Buffer.from("cliente:42/perfil");
const cifrado = await seal(datos, publicKey, { aad });

await open(cifrado, secretKey, { aad }); // correcto
await open(cifrado, secretKey, { aad: Buffer.from("cliente:43/perfil") }).catch((error) => {
  console.log(error.code); // ERR_PQC_DECRYPTION_FAILED
});
```

Los datos asociados se autentican con el mensaje pero no se guardan en él. Un blob cifrado que se copia a otro registro, cliente o campo no se abre allí.

## Firmar y verificar en Node.js {#sign}

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault";

const { publicKey, secretKey } = await generateSigningKeypair();

const orden = Buffer.from("transferir 1000 EUR");
const firma = await sign(orden, secretKey);

console.log(await verify(orden, firma, publicKey)); // true
console.log(await verify(Buffer.from("transferir 9999 EUR"), firma, publicKey)); // false
```

Una firma ocupa 3379 bytes: una firma Ed25519 seguida de una firma ML-DSA-65. Solo es válida si las dos verifican. `verify` devuelve `false` cuando la firma no verifica, así que comprueba siempre su resultado.

### Indicar para qué es una firma con un contexto

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault";

const { publicKey, secretKey } = await generateSigningKeypair();
const mensaje = Buffer.from("reto 7f3a");

const firma = await sign(mensaje, secretKey, { context: Buffer.from("login") });

console.log(await verify(mensaje, firma, publicKey, { context: Buffer.from("login") })); // true
console.log(await verify(mensaje, firma, publicKey, { context: Buffer.from("orden-de-pago") })); // false
```

Una firma solo verifica con el contexto con el que se hizo, así que un reto de inicio de sesión firmado no se puede reutilizar como orden de pago.

### CommonJS

```cjs
const { generateKeypair, seal, open } = require("pqc-vault");

async function main() {
  const { publicKey, secretKey } = await generateKeypair();
  const cifrado = await seal(Buffer.from("hola"), publicKey);
  console.log((await open(cifrado, secretKey)).toString()); // hola
}

main();
```

## Usarlo en el navegador {#browser}

El mismo paquete de npm se ejecuta en una página web. Importa `pqc-vault/web`: es el mismo núcleo en Rust compilado a WebAssembly, con las mismas funciones, y lee y escribe los mismos bytes que todos los demás paquetes. No hay nada que configurar en el empaquetador.

```js
import { generateKeypair, open } from "pqc-vault";
import { seal } from "pqc-vault/web";

// El servidor crea las claves y publica la clave pública.
const { publicKey, secretKey } = await generateKeypair();

// La página cifra hacia ella. `sellado` es un Uint8Array.
const sellado = await seal(new TextEncoder().encode("escrito por el usuario"), publicKey);

// Solo el servidor puede abrirlo.
console.log((await open(sellado, secretKey)).toString()); // escrito por el usuario
```

Una página cifra con claves públicas y verifica firmas. Las claves secretas se quedan en el servidor. La guía [pqc-vault en el navegador]({{page:browser-guide}}) explica la carga, la Content-Security-Policy y los límites, y hay tutoriales con proyectos de ejemplo para [React]({{page:react-tutorial}}), [Next.js]({{page:nextjs-tutorial}}) y [Angular]({{page:angular-tutorial}}).

## Usarlo desde Rust {#rust}

```rust
use pqc_vault::{ensure_valid, generate_keypair, generate_signing_keypair, open, seal, sign};

fn main() -> Result<(), pqc_vault::Error> {
    // Cifrado: X25519 + ML-KEM-768 y después AES-256-GCM.
    let (public_key, secret_key) = generate_keypair()?;
    let sealed = seal(b"registro de cliente", &public_key)?;
    assert_eq!(open(&sealed, &secret_key)?, b"registro de cliente");

    // Firmas: Ed25519 + ML-DSA-65.
    let (verifying_key, signing_key) = generate_signing_keypair()?;
    let signature = sign(b"transferir 1000 EUR", &signing_key)?;
    ensure_valid(b"transferir 1000 EUR", &signature, &verifying_key)?;
    Ok(())
}
```

El crate de Rust ofrece las mismas operaciones como funciones sobre bytes. La referencia completa está en [docs.rs](https://docs.rs/pqc-vault).

## Úsalo desde Python {#python}

```python
import pqc_vault

# Cifrado: X25519 + ML-KEM-768 y después AES-256-GCM.
public_key, secret_key = pqc_vault.generate_keypair()
sealed = pqc_vault.seal(b"registro de cliente", public_key)
assert pqc_vault.open(sealed, secret_key) == b"registro de cliente"

# Firmas: Ed25519 + ML-DSA-65.
verifying_key, signing_key = pqc_vault.generate_signing_keypair()
signature = pqc_vault.sign(b"transferir 1000 EUR", signing_key)
assert pqc_vault.verify(b"transferir 1000 EUR", signature, verifying_key)
```

El paquete de Python ofrece las mismas operaciones como funciones sobre `bytes`, con anotaciones de tipos y una clase de excepción por cada tipo de error. Lee lo que escriben el paquete de Node.js y el crate de Rust, y al revés. La guía paso a paso es [Encriptación postcuántica en Python]({{page:python-tutorial}}).

## Úsalo desde Java {#java}

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class Quickstart {
    public static void main(String[] args) {
        // Cifrado: X25519 + ML-KEM-768, y después AES-256-GCM.
        KeyPair keys = PqcVault.generateKeypair();
        byte[] record = "customer record".getBytes(StandardCharsets.UTF_8);
        byte[] sealed = PqcVault.seal(record, keys.publicKey());
        System.out.println(Arrays.equals(PqcVault.open(sealed, keys.secretKey()), record)); // true

        // Firmas: Ed25519 + ML-DSA-65.
        KeyPair signing = PqcVault.generateSigningKeypair();
        byte[] order = "transfer 1000 EUR".getBytes(StandardCharsets.UTF_8);
        byte[] signature = PqcVault.sign(order, signing.secretKey());
        System.out.println(PqcVault.verify(order, signature, signing.publicKey())); // true
    }
}
```

El paquete de Java es un solo JAR sin dependencias, para Java 8 o superior. Cada operación es un método estático de `PqcVault` sobre `byte[]`, con una clase de excepción por cada tipo de error. Lee lo que escriben el paquete de Node.js, el de Python y el crate de Rust, y al revés. La guía paso a paso es [Encriptación postcuántica en Java]({{page:java-tutorial}}). También hay páginas para [Spring Boot]({{page:java-spring-boot}}), [archivos]({{page:java-file}}), [rotación de claves]({{page:java-key-rotation}}) y [Java 8, 11, 17 y 21]({{page:java-older}}).

## API {#api}

En Node.js todas las funciones reciben `Uint8Array` o `Buffer` y devuelven una promesa. En el navegador, `pqc-vault/web` tiene las mismas funciones y devuelve `Uint8Array`.

| Función | Qué hace |
| --- | --- |
| `generateKeypair()` | Crea un par de claves de cifrado: `{ publicKey, secretKey }`. |
| `seal(data, publicKey, { aad?, suite? })` | Cifra `data` para una clave pública. |
| `open(sealed, secretKey, { aad? })` | Descifra un mensaje cifrado. |
| `generateSigningKeypair({ algorithm? })` | Crea un par de claves de firma, híbrido por defecto. |
| `sign(message, secretKey, { context? })` | Firma un mensaje. |
| `verify(message, signature, publicKey, { context? })` | Devuelve `true` o `false`. |
| `publicKeyFromSecret(secretKey)` | Recalcula la clave pública de una clave secreta. |

Todo fallo es un `PqcVaultError` con un `code` estable, por ejemplo `ERR_PQC_INVALID_KEY` o `ERR_PQC_DECRYPTION_FAILED`. `open` da el mismo error para una clave equivocada, un mensaje modificado o unos datos asociados distintos, de modo que un atacante no puede distinguirlos.

## Cómo funciona {#how}

**Cifrado.** `seal` comprueba la clave del destinatario, hace un intercambio X25519 efímero y una encapsulación ML-KEM-768, y deriva una clave AES-256-GCM de los dos secretos compartidos con HKDF-SHA256. Romper solo X25519 o solo ML-KEM no da la clave.

```text
seal(data, recipient_public_key, aad):
  0. check the recipient key: ML-KEM key check, canonical X25519 encoding
  1. ephemeral X25519   ->  ss_x = DH(ephemeral_sk, recipient_x25519_pk)
                            refused if the result is all-zero (low-order key)
  2. ML-KEM-768 encaps  ->  (kem_ct, ss_pq) = Encaps(recipient_mlkem_pk)
  3. key = HKDF-SHA256(salt = "pqc-vault/v2/salt",
                       ikm  = ss_pq ‖ ss_x,
                       info = "pqc-vault/v2/seal" ‖ suite ‖ kem_ct ‖ ephemeral_pk
                              ‖ SHA-256(recipient public key))
  4. body ‖ tag = AES-256-GCM(key, nonce, data, aad = header ‖ aad)
```

**Firmas.** Las dos mitades firman el mismo mensaje derivado, que incluye el contexto y un hash de la clave pública del firmante. Ninguna de las dos mitades es una firma válida fuera de este esquema.

```text
sign(message, secret_key, context):
  m' = "pqc-vault/v2/hybrid-sign" ‖ len(context) ‖ context
       ‖ SHA-256(signer public key) ‖ SHA-512(message)
  signature = Ed25519.sign(m') ‖ ML-DSA-65.sign(m')

verify: the Ed25519 half AND the ML-DSA-65 half must both verify
```

Las claves, los mensajes cifrados y las firmas son cadenas de bytes versionadas que se describen a sí mismas. La versión 0.2.0 lee todo lo que escribió 0.1.x.

![Cómo combina pqc-vault X25519 y ML-KEM-768 en una sola clave de AES-256-GCM.](figure:hybrid-key)

## Tamaños {#sizes}

| | Clave pública | Clave secreta | Salida |
| --- | --- | --- | --- |
| Cifrado | 1222 bytes | 2438 bytes | datos + 1155 bytes |
| Firma híbrida | 1990 bytes | 70 bytes | 3379 bytes |
| Firma ML-DSA-65 (claves de 0.1.x) | 1958 bytes | 4038 bytes | 3315 bytes |

![Los bytes de un mensaje sellado por pqc-vault. La sobrecarga fija es de 1155 bytes.](figure:sealed-message)

## Cómo se prueba {#tested}

- **Vectores ACVP del NIST:** pasan 150 de 150 para ML-KEM-768 y ML-DSA-65 (generación de claves, encapsulación, desencapsulación, comprobación de claves, firma y verificación).
- **Vectores de Project Wycheproof:** pasan 1653 de 1653 para X25519, Ed25519, AES-256-GCM, HKDF-SHA256, ML-KEM-768 y ML-DSA-65. Otros diecisiete vectores de ML-DSA necesitan una interfaz que el backend no expone y no se ejecutan.
- **Reimplementación independiente:** las pruebas incluyen una segunda implementación de las construcciones híbridas; cada lado debe aceptar lo que produce el otro.
- **Manipulación:** se prueba cada cambio de un solo bit de un mensaje cifrado y debe fallar, igual que las entradas truncadas, alargadas o corrompidas al azar.
- **Fuzzing:** unas 340.000 ejecuciones antes de la versión {{version}} no encontraron ningún pánico, ningún bloqueo ni nada falsificado que se abriera o se verificara.
- **Todas las plataformas:** cada uno de los ocho binarios precompilados se prueba en su propio sistema operativo y arquitectura antes de poder publicarse.
- **Navegadores:** la versión WebAssembly ejecuta la misma batería de pruebas dentro de Chromium, Firefox y WebKit, e intercambia mensajes y firmas con la versión nativa en los dos sentidos.
- **Versiones firmadas:** los paquetes de npm llevan procedencia (provenance) y los binarios precompilados van firmados con cosign.

## Qué no hace {#limits}

- No guarda ni rota claves. Proteger la clave secreta es cosa tuya (un HSM, un KMS, un gestor de secretos).
- `seal` no tiene secreto hacia adelante del lado del destinatario: quien consiga la clave secreta más tarde puede abrir todo lo cifrado para ella.
- `seal` es anónimo. No prueba quién cifró un mensaje; firma además cuando el origen importe.
- Los mensajes se cifran en memoria, de una pieza. No hay modo de flujo (streaming).
- No es un módulo validado FIPS 140-3 y no ha tenido una auditoría de seguridad independiente hecha por terceros.

## Preguntas frecuentes {#faq}

### ¿Qué es pqc-vault?

pqc-vault es una librería de código abierto (Apache-2.0) para Node.js, el navegador, Python, Java y Rust que cifra y firma datos con un algoritmo clásico y uno post-cuántico a la vez. El cifrado combina X25519 con ML-KEM-768 y AES-256-GCM. Las firmas combinan Ed25519 con ML-DSA-65. Un atacante tiene que romper los dos algoritmos de cada pareja.

### ¿Qué es el cifrado post-cuántico híbrido?

El cifrado post-cuántico híbrido deriva una sola clave de cifrado de dos intercambios de claves: uno clásico (X25519 en pqc-vault) y uno post-cuántico (ML-KEM-768). Los datos siguen siendo confidenciales mientras uno de los dos no se rompa. Protege frente a un futuro ordenador cuántico sin renunciar a algoritmos que se han estudiado durante décadas.

### ¿Qué significa "capturar ahora, descifrar después" (harvest now, decrypt later)?

Es un ataque en el que los datos cifrados se graban hoy y se guardan hasta que un ordenador cuántico pueda romper el intercambio de claves que los protegía. Los datos que deben seguir siendo secretos durante años, como datos personales, registros financieros y documentos de identidad, ya están expuestos a él. Cifrar con un intercambio de claves post-cuántico como ML-KEM elimina esa exposición para todo lo que se cifre desde ese momento.

### ¿Es pqc-vault seguro frente a ordenadores cuánticos?

No se conoce ningún ataque cuántico contra ML-KEM-768 y ML-DSA-65, los algoritmos post-cuánticos que usa pqc-vault. El NIST los estandarizó en FIPS 203 y FIPS 204 y sitúa estos conjuntos de parámetros en la categoría de seguridad 3. Ningún algoritmo está demostrado irrompible, y por eso pqc-vault mantiene un algoritmo clásico en cada pareja. La librería no es un módulo validado FIPS 140-3 y no ha tenido una auditoría de seguridad independiente hecha por terceros.

### ¿Cómo cifro datos con ML-KEM en Node.js?

Instala pqc-vault con `npm install pqc-vault`, crea un par de claves con `generateKeypair()` y llama a `seal(data, publicKey)`. Para descifrar, llama a `open(sealed, secretKey)`. `seal` hace un intercambio X25519 y una encapsulación ML-KEM-768, deriva de los dos una clave AES-256-GCM con HKDF-SHA256 y cifra los datos. El resultado ocupa 1155 bytes más que la entrada.

### ¿Cómo firmo datos con ML-DSA en Node.js?

Crea un par de claves con `generateSigningKeypair()`, firma con `sign(message, secretKey)` y comprueba con `verify(message, signature, publicKey)`, que devuelve `true` o `false`. La firma es híbrida: una firma Ed25519 y una firma ML-DSA-65, 3379 bytes en total, y las dos deben verificar.

### ¿Cómo cifro en el navegador, en React o en Angular?

Importa `pqc-vault/web` del mismo paquete de npm. Se ejecuta como WebAssembly con las mismas funciones: `seal(data, publicKey)` cifra en la página hacia la clave pública del servidor, y el servidor abre con `open(sealed, secretKey)`. No hay nada que configurar en el empaquetador. Deja las claves secretas en el servidor y dale a la página solo claves públicas.

### ¿Cómo cifro datos con ML-KEM en Python?

Instala pqc-vault con `pip install pqc-vault`, crea un par de claves con `pqc_vault.generate_keypair()` y llama a `pqc_vault.seal(data, public_key)`. Para descifrar, llama a `pqc_vault.open(sealed, secret_key)`. Las funciones reciben y devuelven `bytes`, y el mensaje cifrado es el mismo que leen el paquete de Node.js y el crate de Rust. Hace falta Python 3.9 o superior.

### ¿Cómo cifro datos con ML-KEM en Java?

Añade la dependencia `io.github.cjmont:pqc-vault` desde Maven Central, crea un par de claves con `PqcVault.generateKeypair()` y llama a `PqcVault.seal(data, keys.publicKey())`. Para descifrar, llama a `PqcVault.open(sealed, keys.secretKey())`. Los métodos reciben y devuelven `byte[]`, y el mensaje cifrado es el mismo que leen los paquetes de Node.js, Python y Rust. Hace falta Java 8 o superior.

### ¿Qué algoritmos usa pqc-vault?

X25519 (RFC 7748) y ML-KEM-768 (FIPS 203) para el intercambio de claves, HKDF-SHA256 (RFC 5869) para derivar la clave, AES-256-GCM para cifrar, y Ed25519 (RFC 8032) con ML-DSA-65 (FIPS 204) para las firmas. ML-KEM es el estándar que salió de Kyber, y ML-DSA el que salió de Dilithium.

### ¿Cuánto ocupan las claves, los mensajes cifrados y las firmas?

Una clave pública de cifrado ocupa 1222 bytes y su clave secreta 2438 bytes. Un mensaje cifrado ocupa 1155 bytes más que los datos. Una clave pública de firma híbrida ocupa 1990 bytes, su clave secreta 70 bytes y una firma 3379 bytes.

### ¿Qué plataformas admite pqc-vault?

Node.js 20 o superior en Linux (glibc 2.17 o superior, y musl como Alpine), macOS (Intel y Apple silicon) y Windows, en x64 y arm64. El paquete de npm trae binarios precompilados para esas ocho plataformas, así que al instalar no se compila nada. Funciona con ESM y CommonJS e incluye tipos de TypeScript. En un navegador, el mismo paquete de npm se ejecuta como WebAssembly, con `pqc-vault/web`. El paquete de Python necesita CPython 3.9 o superior y trae wheels para las mismas ocho plataformas. El paquete de Java necesita Java 8 o superior y lleva la librería nativa de las mismas ocho plataformas dentro de un solo JAR. El crate de Rust necesita Rust 1.89 o superior.

### ¿Implementa pqc-vault la criptografía por su cuenta?

No. ML-KEM y ML-DSA vienen de libcrux, que está formalmente verificado, y las primitivas clásicas vienen de los proyectos RustCrypto y dalek. pqc-vault es la capa de encima: los formatos de claves y mensajes, la construcción híbrida, la validación de las entradas y el empaquetado.

### ¿Cómo se prueba pqc-vault?

El backend pasa 150 de 150 vectores ACVP del NIST y 1653 de 1653 vectores de Project Wycheproof. Las pruebas incluyen una reimplementación independiente de las construcciones híbridas, prueban cada cambio de un solo bit de un mensaje cifrado e incluyen objetivos de fuzzing. Cada uno de los ocho binarios precompilados se prueba en su propia plataforma antes de publicarse.

### ¿Puede pqc-vault 0.2 leer datos escritos por 0.1?

Sí. La versión 0.2.0 abre todos los mensajes, claves y firmas escritos por 0.1.x. Lo que 0.2.0 escribe por defecto es un formato más nuevo que 0.1.x no puede leer, así que actualiza primero todos los lectores. Mientras tanto, `seal(data, key, { suite: 1 })` sigue escribiendo el formato antiguo. La versión 0.3.0 escribe los mismos bytes que 0.2.0.

### ¿Gestiona o guarda claves pqc-vault?

No. Crea claves y las usa, y deja a tu cargo guardarlas y rotarlas. Guarda la clave secreta en un HSM, un KMS o un gestor de secretos, nunca junto a los datos que protege.

## Enlaces {#links}

- Código, incidencias y registro de cambios: [github.com/cjmont/pqc-vault](https://github.com/cjmont/pqc-vault)
- Paquete para Node.js: [npmjs.com/package/pqc-vault](https://www.npmjs.com/package/pqc-vault)
- Paquete para Python: [pypi.org/project/pqc-vault](https://pypi.org/project/pqc-vault/)
- Paquete para Java: [io.github.cjmont:pqc-vault en Maven Central](https://central.sonatype.com/artifact/io.github.cjmont/pqc-vault)
- Crate de Rust: [crates.io/crates/pqc-vault](https://crates.io/crates/pqc-vault), referencia en [docs.rs](https://docs.rs/pqc-vault)
- Reportar una vulnerabilidad: [SECURITY.md](https://github.com/cjmont/pqc-vault/blob/main/SECURITY.md)
- Estándares: [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [RFC 7748 (X25519)](https://www.rfc-editor.org/rfc/rfc7748), [RFC 8032 (Ed25519)](https://www.rfc-editor.org/rfc/rfc8032), [RFC 5869 (HKDF)](https://www.rfc-editor.org/rfc/rfc5869)
- Esta documentación en Markdown plano, para modelos de lenguaje: [llms-full.txt](https://cjmont.github.io/pqc-vault/llms-full.txt) (en inglés)
