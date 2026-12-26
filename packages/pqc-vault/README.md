# pqc-vault

![pqc-vault: hybrid post-quantum cryptography for Node.js, Python, Rust and Java](https://cjmont.github.io/pqc-vault/pqc-banner.jpg)

> 🔐 Cifrado y firmas **post-cuánticas híbridas** para Node.js, con una API
> sencilla estilo libsodium. Protege datos **hoy** contra el ataque
> "guardar ahora, descifrar después" (_harvest-now, decrypt-later_).
>
> 🔐 **Hybrid post-quantum** encryption and signatures for Node.js, with a
> simple libsodium-style API. Protect data **today** against
> _harvest-now, decrypt-later_.

**X25519 + ML-KEM-768** · **Ed25519 + ML-DSA-65** · AES-256-GCM · 150/150 NIST ACVP test vectors

📖 **Documentación:** [cjmont.github.io/pqc-vault/es](https://cjmont.github.io/pqc-vault/es/) · **Documentation:** [cjmont.github.io/pqc-vault](https://cjmont.github.io/pqc-vault/)

[🇪🇸 Español](#-español) · [🇬🇧 English](#-english)

---

## 📦 Instalación / Install

```bash
npm install pqc-vault
```

No compila nada en tu máquina: trae binarios listos para Linux (glibc y
musl/Alpine), macOS y Windows, en x64 y arm64. Funciona con ESM (`import`) y
CommonJS (`require`), Node 20 o superior. Incluye tipos de TypeScript.

_No compilation on your machine: prebuilt binaries for Linux (glibc and
musl/Alpine), macOS and Windows, on x64 and arm64. Works with ESM (`import`)
and CommonJS (`require`), Node 20 or newer. TypeScript types included._

---

# 🇪🇸 Español

Todas las funciones aceptan un `Buffer` o un `Uint8Array`, devuelven una promesa
y entregan un `Buffer`. Como el cifrado trabaja con bytes, conviertes tu
texto u objeto a bytes antes y después.

### 1. Cifrar y descifrar un mensaje

```js
import { generateKeypair, seal, open } from "pqc-vault";

// Creas un par de claves: la pública para cifrar, la secreta para descifrar.
const { publicKey, secretKey } = await generateKeypair();

// Conviertes tu texto a bytes y lo cifras con la clave pública.
const mensaje = Buffer.from("Hola, dato sensible");
const cifrado = await seal(mensaje, publicKey);

// Solo quien tiene la clave secreta puede recuperarlo.
const descifrado = await open(cifrado, secretKey);

console.log(descifrado.toString()); // "Hola, dato sensible"
```

### 2. Cifrar un objeto y atarlo a su registro

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

const cliente = { id: "c_842", nombre: "Ada", iban: "ES91...", dni: "12345678Z" };

// `aad` (datos asociados) no se cifra ni se guarda: ata el cifrado a su sitio.
const aad = Buffer.from(`cliente:${cliente.id}/perfil`);

// objeto -> texto JSON -> bytes
const cifrado = await seal(Buffer.from(JSON.stringify(cliente)), publicKey, { aad });

// bytes -> texto JSON -> objeto. Hay que dar el mismo `aad`.
const recuperado = JSON.parse((await open(cifrado, secretKey, { aad })).toString());
console.log(recuperado.iban); // "ES91..."

// Si alguien copia el cifrado a otro registro, allí no se abre.
await open(cifrado, secretKey, { aad: Buffer.from("cliente:c_001/perfil") }); // rechaza
```

### 3. Firmar y verificar

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault";

// Claves de firma (distintas de las de cifrado).
const { publicKey, secretKey } = await generateSigningKeypair();

const orden = Buffer.from("transferir 1000 EUR");

// `context` dice para qué es la firma: no sirve para ninguna otra cosa.
const context = Buffer.from("orden-de-pago");
const firma = await sign(orden, secretKey, { context });

// Cualquiera verifica con la clave pública y el mismo contexto.
console.log(await verify(orden, firma, publicKey, { context })); // true

// Si el mensaje o el contexto cambian, la verificación da false.
const ordenFalsa = Buffer.from("transferir 9999 EUR");
console.log(await verify(ordenFalsa, firma, publicKey, { context })); // false
console.log(await verify(orden, firma, publicKey, { context: Buffer.from("login") })); // false
```

`verify` devuelve `true` o `false`: comprueba siempre el resultado.

### ¿Por qué "híbrido"?

Cada operación combina un algoritmo clásico y uno post-cuántico, y un atacante
tendría que romper **los dos**:

- **Cifrado:** X25519 + ML-KEM-768.
- **Firmas:** Ed25519 + ML-DSA-65. La firma vale solo si las dos mitades
  verifican.

Así sigues protegido si un ordenador cuántico rompe la criptografía clásica, y
también si los algoritmos nuevos resultan más débiles de lo esperado.

### Errores

Todo fallo rechaza la promesa con un `PqcVaultError` que trae un `code` estable:

```js
import { open, PqcVaultError } from "pqc-vault";

try {
  await open(cifrado, secretKey);
} catch (error) {
  if (error instanceof PqcVaultError && error.code === "ERR_PQC_DECRYPTION_FAILED") {
    // clave equivocada, datos manipulados o `aad` distinto
  }
}
```

| `code` | Significado |
| --- | --- |
| `ERR_PQC_INVALID_ARGUMENT` | Un argumento tiene un tipo o un valor incorrecto, o el objeto de opciones trae un nombre que la función no conoce. |
| `ERR_PQC_INVALID_KEY` | No es una clave del tipo esperado, o no supera la validación. |
| `ERR_PQC_INVALID_CIPHERTEXT` | No es un mensaje cifrado por pqc-vault. |
| `ERR_PQC_DECRYPTION_FAILED` | Clave equivocada, datos manipulados o `aad` distinto. A propósito no dice cuál (para no dar pistas a un atacante). |
| `ERR_PQC_MESSAGE_TOO_LARGE` | El mensaje es demasiado grande. |
| `ERR_PQC_CONTEXT_TOO_LONG` | El `context` supera los 255 bytes. |
| `ERR_PQC_UNSUPPORTED` | La operación no existe para ese tipo de clave. |
| `ERR_PQC_RANDOMNESS_UNAVAILABLE` | Falló el generador aleatorio del sistema. |
| `ERR_PQC_INTERNAL` | Un fallo inesperado dentro de la librería. |

### Recuperar la clave pública

```js
import { publicKeyFromSecret } from "pqc-vault";

const publicKey = await publicKeyFromSecret(secretKey);
```

Sirve con claves de cifrado y con claves de firma híbridas.

### Actualizar desde 0.1.x

0.2.0 lee todo lo que escribió 0.1.x (cifrados, claves y firmas). Lo que
escribe por defecto es nuevo y 0.1.x no lo entiende:

- `seal` escribe el formato nuevo (suite 2). Mientras queden lectores con
  0.1.x, usa `seal(datos, clave, { suite: 1 })`.
- `generateSigningKeypair()` crea claves híbridas. Para verificadores con
  0.1.x, usa `generateSigningKeypair({ algorithm: "ml-dsa-65" })`.
- Los errores ahora son `PqcVaultError` con `code`; antes eran errores
  genéricos. Un argumento de tipo incorrecto ahora rechaza la promesa en vez
  de lanzar.
- Las claves de cifrado no cambian. Hace falta Node 20 o superior.

Actualiza primero quien lee y verifica, y después quien escribe.

---

# 🇬🇧 English

Every function accepts a `Buffer` or a `Uint8Array`, returns a promise and
resolves to a `Buffer`. Since encryption works on bytes, convert your text or
object to bytes before and after.

### 1. Encrypt and decrypt a message

```js
import { generateKeypair, seal, open } from "pqc-vault";

// Make a key pair: public key to encrypt, secret key to decrypt.
const { publicKey, secretKey } = await generateKeypair();

// Turn your text into bytes and encrypt with the public key.
const message = Buffer.from("Hello, sensitive data");
const encrypted = await seal(message, publicKey);

// Only the holder of the secret key can recover it.
const decrypted = await open(encrypted, secretKey);

console.log(decrypted.toString()); // "Hello, sensitive data"
```

### 2. Encrypt an object and tie it to its record

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

const customer = { id: "c_842", name: "Ada", iban: "ES91...", dni: "12345678Z" };

// `aad` (associated data) is neither encrypted nor stored: it ties the
// ciphertext to where it belongs.
const aad = Buffer.from(`customer:${customer.id}/profile`);

// object -> JSON text -> bytes
const encrypted = await seal(Buffer.from(JSON.stringify(customer)), publicKey, { aad });

// bytes -> JSON text -> object. The same `aad` is required.
const recovered = JSON.parse((await open(encrypted, secretKey, { aad })).toString());
console.log(recovered.iban); // "ES91..."

// Copied to another record, the ciphertext does not open there.
await open(encrypted, secretKey, { aad: Buffer.from("customer:c_001/profile") }); // rejects
```

### 3. Sign and verify

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault";

// Signing keys (different from the encryption keys).
const { publicKey, secretKey } = await generateSigningKeypair();

const order = Buffer.from("transfer 1000 EUR");

// `context` says what the signature is for: it is good for nothing else.
const context = Buffer.from("payment-order");
const signature = await sign(order, secretKey, { context });

// Anyone verifies with the public key and the same context.
console.log(await verify(order, signature, publicKey, { context })); // true

// If the message or the context changes, verification returns false.
const forged = Buffer.from("transfer 9999 EUR");
console.log(await verify(forged, signature, publicKey, { context })); // false
console.log(await verify(order, signature, publicKey, { context: Buffer.from("login") })); // false
```

`verify` resolves to `true` or `false`: always check the result.

### Why "hybrid"?

Each operation combines a classical and a post-quantum algorithm, and an
attacker would have to break **both**:

- **Encryption:** X25519 + ML-KEM-768.
- **Signatures:** Ed25519 + ML-DSA-65. A signature is valid only if both halves
  verify.

You stay protected if a quantum computer breaks classical cryptography, and
also if the newer algorithms turn out weaker than expected.

### Errors

Every failure rejects the promise with a `PqcVaultError` carrying a stable
`code`:

```js
import { open, PqcVaultError } from "pqc-vault";

try {
  await open(encrypted, secretKey);
} catch (error) {
  if (error instanceof PqcVaultError && error.code === "ERR_PQC_DECRYPTION_FAILED") {
    // wrong key, tampered data, or a different `aad`
  }
}
```

| `code` | Meaning |
| --- | --- |
| `ERR_PQC_INVALID_ARGUMENT` | An argument has the wrong type or value, or the options object has a name the function does not know. |
| `ERR_PQC_INVALID_KEY` | Not a key of the expected kind, or it fails validation. |
| `ERR_PQC_INVALID_CIPHERTEXT` | Not a message sealed by pqc-vault. |
| `ERR_PQC_DECRYPTION_FAILED` | Wrong key, tampered data or a different `aad`. It deliberately does not say which (so an attacker learns nothing). |
| `ERR_PQC_MESSAGE_TOO_LARGE` | The message is too large. |
| `ERR_PQC_CONTEXT_TOO_LONG` | The `context` is longer than 255 bytes. |
| `ERR_PQC_UNSUPPORTED` | The operation is not available for this kind of key. |
| `ERR_PQC_RANDOMNESS_UNAVAILABLE` | The system random generator failed. |
| `ERR_PQC_INTERNAL` | An unexpected failure inside the library. |

### Recover the public key

```js
import { publicKeyFromSecret } from "pqc-vault";

const publicKey = await publicKeyFromSecret(secretKey);
```

Works for encryption keys and for hybrid signing keys.

### Upgrading from 0.1.x

0.2.0 reads everything 0.1.x wrote (ciphertexts, keys and signatures). What it
writes by default is new, and 0.1.x does not understand it:

- `seal` writes the new format (suite 2). While readers on 0.1.x remain, use
  `seal(data, key, { suite: 1 })`.
- `generateSigningKeypair()` creates hybrid keys. For verifiers on 0.1.x, use
  `generateSigningKeypair({ algorithm: "ml-dsa-65" })`.
- Errors are now `PqcVaultError` with a `code`; they were generic errors
  before. A wrong argument type now rejects the promise instead of throwing.
- Encryption keys do not change. Node 20 or newer is required.

Upgrade whoever reads and verifies first, then whoever writes.

---

## 📚 Más / More

- Esquema híbrido, formato de los mensajes, tamaños y qué se comprueba en cada
  versión: [repositorio](https://github.com/cjmont/pqc-vault#readme) ·
  _Hybrid scheme, message format, sizes and what is checked on every release:
  [repository](https://github.com/cjmont/pqc-vault#readme)._
- Cambios / Changes: [CHANGELOG.md](https://github.com/cjmont/pqc-vault/blob/main/CHANGELOG.md).
- La misma librería para Rust / The same library for Rust:
  [crates.io/crates/pqc-vault](https://crates.io/crates/pqc-vault).
- Reporte de vulnerabilidades / Reporting a vulnerability:
  [SECURITY.md](https://github.com/cjmont/pqc-vault/blob/main/SECURITY.md).

## License

[Apache-2.0](https://github.com/cjmont/pqc-vault/blob/main/LICENSE)
