# pqc-vault

> Hybrid post-quantum encryption and signatures for Node.js and Rust: a small
> libsodium-style API over a formally-verified backend. Protect data **today**
> against **harvest-now, decrypt-later**.
>
> Cifrado y firmas post-cuánticas híbridas para Node.js y Rust: una API pequeña,
> estilo libsodium, sobre un backend formalmente verificado. Protege datos **hoy**
> frente a **capturar ahora, descifrar después**.

[![CI](https://github.com/cjmont/pqc-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/cjmont/pqc-vault/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/pqc-vault)](https://www.npmjs.com/package/pqc-vault)
[![crates.io](https://img.shields.io/crates/v/pqc-vault)](https://crates.io/crates/pqc-vault)

**X25519 + ML-KEM-768** encryption · **Ed25519 + ML-DSA-65** signatures · AES-256-GCM · 150/150 NIST ACVP test vectors

**English** · [Español](#español)

---

## What it is

`pqc-vault` encrypts and signs with a classical algorithm and a post-quantum
algorithm at the same time. An attacker has to break **both**:

| | Classical | Post-quantum | Combined by |
| --- | --- | --- | --- |
| Encryption (`seal` / `open`) | X25519 | ML-KEM-768 | HKDF-SHA256, then AES-256-GCM |
| Signatures (`sign` / `verify`) | Ed25519 | ML-DSA-65 | both signatures must verify |

A quantum computer running Shor's algorithm breaks X25519 and Ed25519; no
quantum attack of that kind is known against ML-KEM and ML-DSA, which NIST
standardised for this purpose (security category 3 for these parameter sets).
The classical half is there in case the newer lattice schemes turn out weaker
than expected.

It does **not** implement any cryptographic primitive by hand. ML-KEM and
ML-DSA come from [libcrux](https://github.com/cryspen/libcrux), which is
formally verified; the classical primitives come from RustCrypto and dalek.
This project is the layer on top: key and message formats, the hybrid
construction, input validation, and packaging.

The same core is published twice, with the same version number:

- **npm**: [`pqc-vault`](https://www.npmjs.com/package/pqc-vault), for Node.js.
  Usage guide in [packages/pqc-vault/README.md](packages/pqc-vault/README.md).
- **crates.io**: [`pqc-vault`](https://crates.io/crates/pqc-vault), for Rust.
  Usage guide in [crates/pqc-vault-core/README.md](crates/pqc-vault-core/README.md).

## Install

```bash
npm install pqc-vault      # Node.js 20 or newer
cargo add pqc-vault        # Rust 1.89 or newer
```

`npm install` never compiles anything. Prebuilt binaries ship for:

| | x64 | arm64 |
| --- | --- | --- |
| Linux (glibc 2.17 or newer) | yes | yes |
| Linux (musl, Alpine) | yes | yes |
| macOS | yes (Intel) | yes (Apple silicon) |
| Windows | yes | yes |

ESM (`import`) and CommonJS (`require`) both work. TypeScript types are included.

## Quickstart

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

const pii = Buffer.from(JSON.stringify({ iban: "ES91...", dni: "12345678Z" }));

const sealed = await seal(pii, publicKey); // safe to store or send
const recovered = await open(sealed, secretKey); // only the secret key opens it

console.log(JSON.parse(recovered.toString()));
```

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault";

const { publicKey, secretKey } = await generateSigningKeypair();

const order = Buffer.from("transfer 1000 EUR");
const signature = await sign(order, secretKey);

await verify(order, signature, publicKey); // true
await verify(Buffer.from("transfer 9999 EUR"), signature, publicKey); // false
```

A runnable end-to-end example is in
[examples/protect-pii.mjs](examples/protect-pii.mjs).

## API (Node.js)

Every function takes `Uint8Array` or `Buffer`, returns a promise, and never
throws synchronously.

```ts
// Encryption
generateKeypair(): Promise<{ publicKey: Buffer; secretKey: Buffer }>;
seal(data, recipientPublicKey, options?: { aad?: Uint8Array; suite?: 1 | 2 }): Promise<Buffer>;
open(sealed, recipientSecretKey, options?: { aad?: Uint8Array }): Promise<Buffer>;

// Signatures
generateSigningKeypair(options?: { algorithm?: "hybrid" | "ml-dsa-65" }): Promise<{ publicKey: Buffer; secretKey: Buffer }>;
sign(message, secretKey, options?: { context?: Uint8Array }): Promise<Buffer>;
verify(message, signature, publicKey, options?: { context?: Uint8Array }): Promise<boolean>;

// Keys
publicKeyFromSecret(secretKey): Promise<Buffer>;
```

The Rust API has the same operations as plain functions over byte slices; see
the [crate guide](crates/pqc-vault-core/README.md).

### Associated data (`aad`)

Bytes that are authenticated with the message but not stored in it. `open`
needs the same bytes. Use them to tie a sealed blob to where it belongs, so a
blob copied to another record does not open there:

```js
const aad = Buffer.from(`customer:${id}/profile`);
const sealed = await seal(data, publicKey, { aad });
await open(sealed, secretKey, { aad }); // ok
await open(sealed, secretKey, { aad: Buffer.from("customer:other/profile") }); // rejects
```

### Signature context (`context`)

Up to 255 bytes that say what a signature is for. A signature only verifies
under the context it was made with, so a signed login challenge cannot be
replayed as a payment order:

```js
const signature = await sign(message, secretKey, { context: Buffer.from("payment-order") });
await verify(message, signature, publicKey, { context: Buffer.from("payment-order") }); // true
await verify(message, signature, publicKey, { context: Buffer.from("login") }); // false
```

### Errors

Every rejection is a `PqcVaultError` with a stable `code`:

| `code` | Meaning |
| --- | --- |
| `ERR_PQC_INVALID_ARGUMENT` | An argument has the wrong type or value, or the options object has a name the function does not know. |
| `ERR_PQC_INVALID_KEY` | Not a key of the expected kind, or key material that fails validation. |
| `ERR_PQC_INVALID_CIPHERTEXT` | Not a sealed message (bad magic, version, suite or length). |
| `ERR_PQC_DECRYPTION_FAILED` | Wrong key, modified message, or different associated data. The cause is deliberately not told apart. |
| `ERR_PQC_MESSAGE_TOO_LARGE` | More than one sealed message can carry. |
| `ERR_PQC_CONTEXT_TOO_LONG` | A signature context above 255 bytes. |
| `ERR_PQC_UNSUPPORTED` | The operation is not available for this kind of key. |
| `ERR_PQC_RANDOMNESS_UNAVAILABLE` | The system random generator failed. |
| `ERR_PQC_INTERNAL` | An unexpected failure inside the library. |

`verify` resolves to `false` for a signature that does not verify; it only
rejects for a malformed public key or a wrong argument. Always check its result.

## Upgrading from 0.1.x

0.2.0 reads everything 0.1.x wrote: stored ciphertexts, keys and signatures
keep working. What 0.2.0 **writes** by default is new, and 0.1.x cannot read it.

| | 0.1.x | 0.2.0 default | To keep writing the old format |
| --- | --- | --- | --- |
| Sealed message | suite 1 | suite 2 | `seal(data, key, { suite: 1 })` |
| Signing key | ML-DSA-65 | Ed25519 + ML-DSA-65 | `generateSigningKeypair({ algorithm: "ml-dsa-65" })` |

If 0.1.x and 0.2.0 run side by side, upgrade every reader and verifier first,
then let the writers use the defaults. Encryption keys do not change. Errors
changed shape in Node (see above). The full list is in
[CHANGELOG.md](CHANGELOG.md).

## How it works

### Encryption

```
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

The output is a versioned, self-describing message, 1155 bytes longer than the
data:

```
"PQCV" (4) | version (1) | suite (1) | flags (1)
           | ML-KEM ciphertext (1088) | ephemeral X25519 key (32)
           | nonce (12) | body (N) | GCM tag (16)
```

- Both shared secrets feed the key derivation: breaking only X25519 or only
  ML-KEM does not give the AES key.
- The whole header is authenticated, so changing the version, the suite, the
  KEM ciphertext, the ephemeral key or the nonce makes `open` fail.
- The key derivation includes the recipient public key, so a message opens only
  under the key it was sealed to.
- `seal` is anonymous: it does not say who sealed the message. To prove the
  origin, sign as well.

### Signatures

```
sign(message, secret_key, context):
  m' = "pqc-vault/v2/hybrid-sign" ‖ len(context) ‖ context
       ‖ SHA-256(signer public key) ‖ SHA-512(message)
  signature = Ed25519.sign(m') ‖ ML-DSA-65.sign(m')

verify: the Ed25519 half AND the ML-DSA-65 half must both verify
```

Neither half signs the message directly, so neither half is a valid signature
outside this scheme, and a signature is bound to its context and to the exact
public key.

### Sizes (bytes)

| | Public key | Secret key | Output |
| --- | --- | --- | --- |
| Encryption | 1222 | 2438 | data + 1155 |
| Hybrid signature | 1990 | 70 | 3379 |
| ML-DSA-65 signature (0.1.x keys) | 1958 | 4038 | 3315 |

## What is checked

- **NIST ACVP vectors.** The pinned libcrux backend is run against the official
  [ACVP test vectors](https://github.com/usnistgov/ACVP-Server) for ML-KEM-768
  and ML-DSA-65 (key generation, encapsulation, decapsulation, key checks,
  signing, verification): **150 of 150** pass, on every CI run. The vendored
  vectors are pinned by SHA-256.
- **Project Wycheproof vectors.** The backend is also run against the
  [Wycheproof](https://github.com/C2SP/wycheproof) vectors for X25519, Ed25519,
  AES-256-GCM, HKDF-SHA256, ML-KEM-768 and ML-DSA-65, the inputs that have
  broken real implementations (low-order and non-canonical points, malleable
  signatures, unreduced keys, signatures at the edge of every bound):
  **1653 of 1653** pass. Seventeen more ML-DSA vectors need an interface the
  backend does not expose and are not run. The ML-KEM keys Wycheproof marks
  invalid and the X25519 points it flags as low-order or non-canonical are
  also given to the library itself, which must refuse them.
- **Formally-verified primitives.** ML-KEM and ML-DSA come from libcrux, which
  is verified with hax/F\*.
- **Published vectors for the classical half.** X25519 (RFC 7748), HKDF-SHA256
  (RFC 5869), Ed25519 (RFC 8032) and AES-256-GCM.
- **An independent re-implementation** of both encryption suites and of the
  hybrid signature lives in the test suite; each side must accept what the
  other produces.
- **Tampering.** Every single-bit change of a sealed message is tried and must
  fail; so are truncated, extended and randomly corrupted inputs, every
  low-order X25519 point, and keys of the wrong kind.
- **Fuzzing.** Three cargo-fuzz targets give arbitrary bytes and damaged
  copies of valid blobs to everything that parses an input ([fuzz/](fuzz/)).
  They are run before a release, not on every commit. The session for 0.2.0,
  about 340,000 executions, found no panic, no hang and nothing forged that
  opened or verified.
- **Compatibility.** Fixtures written by 0.1.4 and by 0.2.0 are read on every
  run.
- **Every platform.** Each of the eight prebuilt binaries is built and then
  tested on its own operating system and architecture before it can be
  published (the Intel macOS binary runs under Rosetta); the core tests also
  run on x86-64 and arm64. Before publishing, the packed npm tarballs are
  installed into an empty project and used.
- **Signed releases.** npm packages carry **provenance** (verify with
  `npm audit signatures`); prebuilt binaries are signed with **cosign**
  (keyless) and attached to each GitHub release.
- **No oracle.** `open` reports one generic failure for a wrong key, a modified
  message or different associated data.
- **System entropy.** All randomness comes from the operating system through
  `getrandom`.

## What it does not do

- It does not store or rotate keys. The secret key is yours to protect (an
  HSM, a KMS, a secrets manager); never keep it next to the ciphertext.
- `seal` has no forward secrecy on the recipient side: whoever obtains the
  secret key later can open every message sealed to it.
- Messages are sealed in memory, in one piece. There is no streaming mode.

## Repository

```
crates/pqc-vault-core   the cryptography, in Rust (published as the `pqc-vault` crate)
crates/pqc-vault-napi   the Node.js binding (napi-rs)
packages/pqc-vault      the npm package: TypeScript API, ESM + CommonJS
examples/               a runnable example
scripts/                vector vendoring, version check, post-release check
```

```bash
cargo test -p pqc-vault                            # core tests and NIST vectors
npm --prefix packages/pqc-vault ci
npm --prefix packages/pqc-vault run build          # native addon + TypeScript
npm --prefix packages/pqc-vault test
```

Changes are listed in [CHANGELOG.md](CHANGELOG.md). To report a vulnerability,
see [SECURITY.md](SECURITY.md).

## Related

- [`pqc-vault-tfm`](https://www.npmjs.com/package/pqc-vault-tfm): the author's
  academic reference implementation (from scratch, educational). `pqc-vault` is
  the production package and delegates to verified backends instead.

## License

[Apache-2.0](LICENSE)

---

# Español

[English](#pqc-vault) · **Español**

## Qué es

`pqc-vault` cifra y firma con un algoritmo clásico y uno post-cuántico a la
vez. Un atacante tiene que romper **los dos**:

| | Clásico | Post-cuántico | Cómo se combinan |
| --- | --- | --- | --- |
| Cifrado (`seal` / `open`) | X25519 | ML-KEM-768 | HKDF-SHA256 y después AES-256-GCM |
| Firmas (`sign` / `verify`) | Ed25519 | ML-DSA-65 | las dos firmas deben verificar |

Un ordenador cuántico con el algoritmo de Shor rompe X25519 y Ed25519; contra
ML-KEM y ML-DSA no se conoce ningún ataque cuántico de ese tipo, y el NIST los
estandarizó con ese fin (categoría de seguridad 3 para estos parámetros). La
mitad clásica está por si los esquemas de retículos, más recientes, resultan
más débiles de lo esperado.

**No** implementa ninguna primitiva criptográfica a mano. ML-KEM y ML-DSA
vienen de [libcrux](https://github.com/cryspen/libcrux), que está formalmente
verificado; las primitivas clásicas vienen de RustCrypto y dalek. Este proyecto
es la capa de encima: formatos de claves y mensajes, la construcción híbrida,
la validación de entradas y el empaquetado.

El mismo núcleo se publica dos veces, con el mismo número de versión:

- **npm**: [`pqc-vault`](https://www.npmjs.com/package/pqc-vault), para Node.js.
  Guía de uso en [packages/pqc-vault/README.md](packages/pqc-vault/README.md).
- **crates.io**: [`pqc-vault`](https://crates.io/crates/pqc-vault), para Rust.
  Guía de uso en [crates/pqc-vault-core/README.md](crates/pqc-vault-core/README.md).

## Instalación

```bash
npm install pqc-vault      # Node.js 20 o superior
cargo add pqc-vault        # Rust 1.89 o superior
```

`npm install` no compila nada. Hay binarios ya compilados para:

| | x64 | arm64 |
| --- | --- | --- |
| Linux (glibc 2.17 o superior) | sí | sí |
| Linux (musl, Alpine) | sí | sí |
| macOS | sí (Intel) | sí (Apple silicon) |
| Windows | sí | sí |

Funciona con ESM (`import`) y con CommonJS (`require`). Incluye los tipos de
TypeScript.

## Inicio rápido

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

const datos = Buffer.from(JSON.stringify({ iban: "ES91...", dni: "12345678Z" }));

const cifrado = await seal(datos, publicKey); // se puede guardar o enviar
const recuperado = await open(cifrado, secretKey); // solo la clave secreta lo abre

console.log(JSON.parse(recuperado.toString()));
```

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault";

const { publicKey, secretKey } = await generateSigningKeypair();

const orden = Buffer.from("transferir 1000 EUR");
const firma = await sign(orden, secretKey);

await verify(orden, firma, publicKey); // true
await verify(Buffer.from("transferir 9999 EUR"), firma, publicKey); // false
```

Hay un ejemplo completo y ejecutable en
[examples/protect-pii.mjs](examples/protect-pii.mjs).

## API (Node.js)

Todas las funciones aceptan `Uint8Array` o `Buffer`, devuelven una promesa y
nunca lanzan de forma síncrona. Las firmas de las funciones están en la
[sección en inglés](#api-nodejs). La API de Rust ofrece las mismas operaciones
como funciones sobre bytes; está en la
[guía del crate](crates/pqc-vault-core/README.md).

### Datos asociados (`aad`)

Bytes que se autentican junto con el mensaje pero no se guardan en él. `open`
necesita los mismos bytes. Sirven para atar un dato cifrado al sitio al que
pertenece: si alguien lo copia a otro registro, allí no se abre.

```js
const aad = Buffer.from(`cliente:${id}/perfil`);
const cifrado = await seal(datos, publicKey, { aad });
await open(cifrado, secretKey, { aad }); // correcto
await open(cifrado, secretKey, { aad: Buffer.from("cliente:otro/perfil") }); // rechaza
```

### Contexto de la firma (`context`)

Hasta 255 bytes que dicen para qué es una firma. Una firma solo verifica con el
contexto con el que se hizo, así que un reto de inicio de sesión firmado no se
puede reutilizar como orden de pago.

```js
const firma = await sign(mensaje, secretKey, { context: Buffer.from("orden-de-pago") });
await verify(mensaje, firma, publicKey, { context: Buffer.from("orden-de-pago") }); // true
await verify(mensaje, firma, publicKey, { context: Buffer.from("login") }); // false
```

### Errores

Todo rechazo es un `PqcVaultError` con un `code` estable:

| `code` | Significado |
| --- | --- |
| `ERR_PQC_INVALID_ARGUMENT` | Un argumento tiene un tipo o un valor incorrecto, o el objeto de opciones trae un nombre que la función no conoce. |
| `ERR_PQC_INVALID_KEY` | No es una clave del tipo esperado, o no supera la validación. |
| `ERR_PQC_INVALID_CIPHERTEXT` | No es un mensaje cifrado (cabecera, versión, suite o longitud incorrectas). |
| `ERR_PQC_DECRYPTION_FAILED` | Clave equivocada, mensaje modificado o datos asociados distintos. A propósito no se distingue la causa. |
| `ERR_PQC_MESSAGE_TOO_LARGE` | Más de lo que cabe en un mensaje cifrado. |
| `ERR_PQC_CONTEXT_TOO_LONG` | Un contexto de firma de más de 255 bytes. |
| `ERR_PQC_UNSUPPORTED` | La operación no existe para ese tipo de clave. |
| `ERR_PQC_RANDOMNESS_UNAVAILABLE` | Falló el generador aleatorio del sistema. |
| `ERR_PQC_INTERNAL` | Un fallo inesperado dentro de la librería. |

`verify` devuelve `false` si la firma no verifica; solo rechaza si la clave
pública está mal formada o un argumento es incorrecto. Comprueba siempre su
resultado.

## Actualizar desde 0.1.x

0.2.0 lee todo lo que escribió 0.1.x: los cifrados, las claves y las firmas
guardadas siguen funcionando. Lo que 0.2.0 **escribe** por defecto es nuevo, y
0.1.x no lo puede leer.

| | 0.1.x | 0.2.0 por defecto | Para seguir escribiendo el formato antiguo |
| --- | --- | --- | --- |
| Mensaje cifrado | suite 1 | suite 2 | `seal(datos, clave, { suite: 1 })` |
| Clave de firma | ML-DSA-65 | Ed25519 + ML-DSA-65 | `generateSigningKeypair({ algorithm: "ml-dsa-65" })` |

Si 0.1.x y 0.2.0 conviven, actualiza primero todos los lectores y
verificadores, y después deja que los escritores usen los valores por defecto.
Las claves de cifrado no cambian. En Node los errores cambian de forma (ver
arriba). La lista completa está en [CHANGELOG.md](CHANGELOG.md).

## Cómo funciona

El esquema detallado, el formato de los mensajes y los tamaños están en la
[sección en inglés](#how-it-works). En resumen:

- **Cifrado.** Se hace un intercambio X25519 efímero y un encapsulado
  ML-KEM-768 contra la clave del destinatario. Los dos secretos compartidos
  entran en HKDF-SHA256 junto con el mensaje KEM, la clave efímera y un hash de
  la clave pública del destinatario; la clave resultante cifra con AES-256-GCM.
  Romper solo X25519 o solo ML-KEM no da la clave.
- **Integridad.** Toda la cabecera y los datos asociados están autenticados:
  cualquier cambio hace fallar `open`.
- **Firmas.** Ed25519 y ML-DSA-65 firman el mismo resumen, que incluye el
  contexto, la clave pública del firmante y el hash del mensaje. La firma es
  válida solo si las dos mitades verifican.
- `seal` es anónimo: no dice quién cifró. Para probar el origen, firma además.

## Qué se comprueba

- **Vectores ACVP del NIST.** El backend libcrux fijado se ejecuta contra los
  [vectores oficiales](https://github.com/usnistgov/ACVP-Server) de ML-KEM-768
  y ML-DSA-65: pasan **150 de 150**, en cada ejecución de CI.
- **Vectores de Project Wycheproof.** El backend se ejecuta también contra los
  vectores de [Wycheproof](https://github.com/C2SP/wycheproof) para X25519,
  Ed25519, AES-256-GCM, HKDF-SHA256, ML-KEM-768 y ML-DSA-65, las entradas que
  han roto implementaciones reales (puntos de orden bajo y no canónicos,
  firmas maleables, claves no reducidas, firmas en el límite de cada cota):
  pasan **1653 de 1653**. Otros diecisiete vectores de ML-DSA necesitan una
  interfaz que el backend no expone y no se ejecutan. Las claves ML-KEM que
  Wycheproof marca como inválidas y los puntos X25519 que señala como de
  orden bajo o no canónicos se entregan además a la propia librería, que
  debe rechazarlos.
- **Primitivas formalmente verificadas.** ML-KEM y ML-DSA vienen de libcrux,
  verificado con hax/F\*.
- **Vectores publicados para la mitad clásica.** X25519 (RFC 7748), HKDF-SHA256
  (RFC 5869), Ed25519 (RFC 8032) y AES-256-GCM.
- **Una reimplementación independiente** de las dos suites de cifrado y de la
  firma híbrida dentro de las pruebas; cada lado debe aceptar lo que produce el
  otro.
- **Manipulación.** Se prueba cada cambio de un solo bit de un mensaje cifrado,
  y debe fallar; también entradas truncadas, alargadas o corrompidas al azar,
  todos los puntos X25519 de orden bajo y claves del tipo equivocado.
- **Fuzzing.** Tres objetivos de cargo-fuzz entregan bytes arbitrarios y
  copias dañadas de blobs válidos a todo lo que interpreta una entrada
  ([fuzz/](fuzz/)). Se ejecutan antes de una versión, no en cada commit. La
  sesión de 0.2.0, unas 340.000 ejecuciones, no encontró ningún pánico, ningún
  bloqueo ni nada falsificado que se abriera o se verificara.
- **Compatibilidad.** En cada ejecución se leen datos escritos por 0.1.4 y por
  0.2.0.
- **Todas las plataformas.** Cada uno de los ocho binarios se compila y se
  prueba en su propio sistema operativo y arquitectura antes de poder
  publicarse (el binario de macOS Intel se ejecuta bajo Rosetta). Antes de
  publicar, los paquetes npm ya empaquetados se instalan en un proyecto vacío
  y se usan.
- **Publicaciones firmadas.** Los paquetes npm llevan **provenance** (se
  verifica con `npm audit signatures`); los binarios van firmados con
  **cosign** y adjuntos a cada release de GitHub.
- **Sin oráculo.** `open` da un único error genérico para clave equivocada,
  mensaje modificado o datos asociados distintos.
- **Entropía del sistema.** Toda la aleatoriedad viene del sistema operativo,
  a través de `getrandom`.

## Qué no hace

- No guarda ni rota claves. Proteger la clave secreta es cosa tuya (un HSM, un
  KMS, un gestor de secretos); nunca la guardes junto a los datos cifrados.
- `seal` no tiene secreto hacia adelante del lado del destinatario: quien
  consiga la clave secreta más tarde puede abrir todo lo cifrado para ella.
- Los mensajes se cifran en memoria, de una pieza. No hay modo de flujo
  (streaming).

Los cambios están en [CHANGELOG.md](CHANGELOG.md). Para reportar una
vulnerabilidad, ver [SECURITY.md](SECURITY.md).

## Licencia

[Apache-2.0](LICENSE)
