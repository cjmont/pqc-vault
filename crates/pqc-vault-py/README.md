# pqc-vault

![pqc-vault: hybrid post-quantum cryptography for Node.js, Python, Rust and Java](https://cjmont.github.io/pqc-vault/pqc-banner.jpg)

> 🔐 Cifrado y firmas **post-cuánticas híbridas** para Python, con una API
> sencilla. Protege datos **hoy** contra el ataque "guardar ahora, descifrar
> después" (_harvest-now, decrypt-later_).
>
> 🔐 **Hybrid post-quantum** encryption and signatures for Python, with a
> simple API. Protect data **today** against _harvest-now, decrypt-later_.

**X25519 + ML-KEM-768** · **Ed25519 + ML-DSA-65** · AES-256-GCM · 150/150 NIST ACVP test vectors

📖 **Documentación:** [cjmont.github.io/pqc-vault/es](https://cjmont.github.io/pqc-vault/es/) · **Documentation:** [cjmont.github.io/pqc-vault](https://cjmont.github.io/pqc-vault/)

[Español](#español) · [English](#english)

---

## Instalación / Install

```bash
pip install pqc-vault
```

No compila nada en tu máquina: trae ruedas (wheels) listas para Linux (glibc y
musl/Alpine), macOS y Windows, en x64 y arm64. Python 3.9 o superior (CPython).
Incluye anotaciones de tipos.

_No compilation on your machine: prebuilt wheels for Linux (glibc and
musl/Alpine), macOS and Windows, on x64 and arm64. Python 3.9 or newer
(CPython). Type hints included._

---

# Español

Todas las funciones aceptan `bytes`, `bytearray` o `memoryview` y devuelven
`bytes`. Como el cifrado trabaja con bytes, conviertes tu texto u objeto a
bytes antes y después.

### 1. Cifrar y descifrar un mensaje

```python
import pqc_vault

clave_publica, clave_secreta = pqc_vault.generate_keypair()

cifrado = pqc_vault.seal("hola mundo".encode(), clave_publica)
texto = pqc_vault.open(cifrado, clave_secreta).decode()

print(texto)  # hola mundo
```

Entrega la clave pública a quien cifra. Guarda la clave secreta solo donde se
descifra, en un gestor de secretos.

### 2. Cifrar un objeto y atarlo a su registro

`aad` son datos asociados: no se guardan en el resultado, pero el mensaje solo
se abre con el mismo valor. Un registro copiado a otra fila se rechaza.

```python
import json
import pqc_vault

clave_publica, clave_secreta = pqc_vault.generate_keypair()

cliente = {"nombre": "Ada Lovelace", "iban": "ES9121000418450200051332"}
aad = b"clientes/842"

cifrado = pqc_vault.seal(json.dumps(cliente).encode(), clave_publica, aad=aad)
abierto = json.loads(pqc_vault.open(cifrado, clave_secreta, aad=aad))

print(abierto["nombre"])  # Ada Lovelace
```

### 3. Firmar y verificar

Las firmas usan un par de claves aparte. `context` dice para qué es la firma:
una firma hecha para un fin no vale para otro.

```python
import pqc_vault

clave_publica, clave_secreta = pqc_vault.generate_signing_keypair()

orden = b"transferir 100 EUR"
firma = pqc_vault.sign(orden, clave_secreta, context=b"pagos")

print(pqc_vault.verify(orden, firma, clave_publica, context=b"pagos"))  # True
print(pqc_vault.verify(b"transferir 9999 EUR", firma, clave_publica, context=b"pagos"))  # False
print(pqc_vault.verify(orden, firma, clave_publica, context=b"login"))  # False
```

`verify` devuelve `True` o `False`: comprueba siempre el resultado.

### ¿Por qué "híbrido"?

Cada operación combina un algoritmo clásico y uno post-cuántico, y un atacante
tendría que romper **los dos**:

- **Cifrado:** X25519 + ML-KEM-768.
- **Firmas:** Ed25519 + ML-DSA-65. La firma vale solo si las dos mitades
  verifican.

Así sigues protegido si un ordenador cuántico rompe la criptografía clásica, y
también si los algoritmos nuevos resultan más débiles de lo esperado.

### Errores

Todo fallo criptográfico es un `PqcVaultError` con un `code` estable. Cada
`code` tiene además su propia clase, para usarla en un `except`:

```python
import pqc_vault

clave_publica, clave_secreta = pqc_vault.generate_keypair()
cifrado = pqc_vault.seal(b"saldo 1250,00", clave_publica, aad=b"cuentas/7")

try:
    pqc_vault.open(cifrado, clave_secreta, aad=b"cuentas/8")
except pqc_vault.DecryptionFailedError as error:
    # clave equivocada, datos manipulados o `aad` distinto
    print(error.code)  # ERR_PQC_DECRYPTION_FAILED
```

| Clase | `code` | Significado |
| --- | --- | --- |
| `InvalidKeyError` | `ERR_PQC_INVALID_KEY` | No es una clave del tipo esperado, o no supera la validación. |
| `InvalidCiphertextError` | `ERR_PQC_INVALID_CIPHERTEXT` | No es un mensaje cifrado por pqc-vault. |
| `DecryptionFailedError` | `ERR_PQC_DECRYPTION_FAILED` | Clave equivocada, datos manipulados o `aad` distinto. A propósito no dice cuál (para no dar pistas a un atacante). |
| `MessageTooLargeError` | `ERR_PQC_MESSAGE_TOO_LARGE` | El mensaje es demasiado grande. |
| `ContextTooLongError` | `ERR_PQC_CONTEXT_TOO_LONG` | El `context` supera los 255 bytes. |
| `UnsupportedError` | `ERR_PQC_UNSUPPORTED` | La operación no existe para ese tipo de clave. |
| `RandomnessUnavailableError` | `ERR_PQC_RANDOMNESS_UNAVAILABLE` | Falló el generador aleatorio del sistema. |
| `InternalError` | `ERR_PQC_INTERNAL` | Un fallo inesperado dentro de la librería. |

Un argumento de tipo incorrecto (por ejemplo un `str` donde van bytes) lanza
`TypeError`, y una opción con un valor que no existe lanza `ValueError`.

### Recuperar la clave pública

```python
import pqc_vault

clave_publica, clave_secreta = pqc_vault.generate_keypair()

print(pqc_vault.public_key_from_secret(clave_secreta) == clave_publica)  # True
```

Sirve con claves de cifrado y con claves de firma híbridas.

### Hilos y asyncio

Cada función libera el intérprete mientras trabaja, así que otros hilos siguen
ejecutándose. En código `asyncio`, usa `await asyncio.to_thread(pqc_vault.seal, datos, clave)`.

### El mismo formato en Node.js y Rust

Las claves, los mensajes cifrados y las firmas son los mismos bytes que
escriben el paquete de npm y el crate de Rust. Lo que cifra un servicio en
Python lo abre uno en Node.js o en Rust, y al revés.

### Notas

- Python no puede borrar de la memoria un objeto `bytes`. La librería borra
  sus propias copias de las claves secretas y de los datos descifrados; las
  que recibes las proteges tú.
- `repr()` de un par de claves no muestra la clave secreta.
- Para escribir el formato de pqc-vault 0.1.x: `seal(datos, clave, suite=1)` y
  `generate_signing_keypair(algorithm="ml-dsa-65")`.

---

# English

Every function takes `bytes`, `bytearray` or `memoryview` and returns `bytes`.
Encryption works on bytes, so you convert your text or object to bytes before
and after.

### 1. Encrypt and decrypt a message

```python
import pqc_vault

public_key, secret_key = pqc_vault.generate_keypair()

sealed = pqc_vault.seal("hello world".encode(), public_key)
text = pqc_vault.open(sealed, secret_key).decode()

print(text)  # hello world
```

Give the public key to whoever encrypts. Keep the secret key only where data is
decrypted, in a secret manager.

### 2. Encrypt an object and tie it to its record

`aad` is associated data: it is not stored in the result, but the message only
opens with the same value. A record copied to another row is refused.

```python
import json
import pqc_vault

public_key, secret_key = pqc_vault.generate_keypair()

customer = {"name": "Ada Lovelace", "iban": "ES9121000418450200051332"}
aad = b"customers/842"

sealed = pqc_vault.seal(json.dumps(customer).encode(), public_key, aad=aad)
opened = json.loads(pqc_vault.open(sealed, secret_key, aad=aad))

print(opened["name"])  # Ada Lovelace
```

### 3. Sign and verify

Signatures use a separate key pair. `context` says what the signature is for: a
signature made for one purpose is not valid for another.

```python
import pqc_vault

public_key, secret_key = pqc_vault.generate_signing_keypair()

order = b"transfer 100 EUR"
signature = pqc_vault.sign(order, secret_key, context=b"payments")

print(pqc_vault.verify(order, signature, public_key, context=b"payments"))  # True
print(pqc_vault.verify(b"transfer 9999 EUR", signature, public_key, context=b"payments"))  # False
print(pqc_vault.verify(order, signature, public_key, context=b"login"))  # False
```

`verify` returns `True` or `False`: always check the result.

### Why "hybrid"?

Every operation combines a classical algorithm and a post-quantum one, and an
attacker would have to break **both**:

- **Encryption:** X25519 + ML-KEM-768.
- **Signatures:** Ed25519 + ML-DSA-65. A signature is valid only if both halves
  verify.

You stay protected if a quantum computer breaks classical cryptography, and
also if the new algorithms turn out weaker than expected.

### Errors

Every cryptographic failure is a `PqcVaultError` with a stable `code`. Each
`code` also has its own class, to use in an `except`:

```python
import pqc_vault

public_key, secret_key = pqc_vault.generate_keypair()
sealed = pqc_vault.seal(b"balance 1250.00", public_key, aad=b"accounts/7")

try:
    pqc_vault.open(sealed, secret_key, aad=b"accounts/8")
except pqc_vault.DecryptionFailedError as error:
    # wrong key, modified data or different `aad`
    print(error.code)  # ERR_PQC_DECRYPTION_FAILED
```

| Class | `code` | Meaning |
| --- | --- | --- |
| `InvalidKeyError` | `ERR_PQC_INVALID_KEY` | Not a key of the expected kind, or it fails validation. |
| `InvalidCiphertextError` | `ERR_PQC_INVALID_CIPHERTEXT` | Not a message sealed by pqc-vault. |
| `DecryptionFailedError` | `ERR_PQC_DECRYPTION_FAILED` | Wrong key, modified data or different `aad`. It does not say which on purpose (to give an attacker no hints). |
| `MessageTooLargeError` | `ERR_PQC_MESSAGE_TOO_LARGE` | The message is too large. |
| `ContextTooLongError` | `ERR_PQC_CONTEXT_TOO_LONG` | The `context` is above 255 bytes. |
| `UnsupportedError` | `ERR_PQC_UNSUPPORTED` | The operation does not exist for that key type. |
| `RandomnessUnavailableError` | `ERR_PQC_RANDOMNESS_UNAVAILABLE` | The system random generator failed. |
| `InternalError` | `ERR_PQC_INTERNAL` | An unexpected failure inside the library. |

An argument of the wrong type (a `str` where bytes are expected, for example)
raises `TypeError`, and an option with a value that does not exist raises
`ValueError`.

### Recover the public key

```python
import pqc_vault

public_key, secret_key = pqc_vault.generate_keypair()

print(pqc_vault.public_key_from_secret(secret_key) == public_key)  # True
```

It works with encryption keys and with hybrid signing keys.

### Threads and asyncio

Every function releases the interpreter while it works, so other threads keep
running. In `asyncio` code, use `await asyncio.to_thread(pqc_vault.seal, data, key)`.

### The same format in Node.js and Rust

Keys, sealed messages and signatures are the same bytes the npm package and the
Rust crate write. What a Python service seals, a Node.js or Rust service opens,
and the other way round.

### Notes

- Python cannot erase a `bytes` object from memory. The library erases its own
  copies of secret keys and decrypted data; the ones you receive are yours to
  protect.
- `repr()` of a key pair does not show the secret key.
- To write the format of pqc-vault 0.1.x: `seal(data, key, suite=1)` and
  `generate_signing_keypair(algorithm="ml-dsa-65")`.

---

## Más / More

- Esquema híbrido, formato de los mensajes, tamaños y qué se comprueba en cada
  versión: [repositorio](https://github.com/cjmont/pqc-vault#readme) ·
  _Hybrid scheme, message format, sizes and what is checked on every release:
  [repository](https://github.com/cjmont/pqc-vault#readme)._
- Cambios / Changes: [CHANGELOG.md](https://github.com/cjmont/pqc-vault/blob/main/CHANGELOG.md).
- La misma librería para Node.js y Rust / The same library for Node.js and Rust:
  [npm](https://www.npmjs.com/package/pqc-vault) ·
  [crates.io](https://crates.io/crates/pqc-vault).
- Reporte de vulnerabilidades / Reporting a vulnerability:
  [SECURITY.md](https://github.com/cjmont/pqc-vault/blob/main/SECURITY.md).

## License

[Apache-2.0](https://github.com/cjmont/pqc-vault/blob/main/LICENSE)
