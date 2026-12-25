# pqc-vault

> 🔐 Cifrado y firmas **post-cuánticas híbridas** para Java, con una API
> sencilla. Protege datos **hoy** contra el ataque "guardar ahora, descifrar
> después" (_harvest-now, decrypt-later_).
>
> 🔐 **Hybrid post-quantum** encryption and signatures for Java, with a
> simple API. Protect data **today** against _harvest-now, decrypt-later_.

**X25519 + ML-KEM-768** · **Ed25519 + ML-DSA-65** · AES-256-GCM · 150/150 NIST ACVP test vectors

📖 **Documentación:** [cjmont.github.io/pqc-vault/es](https://cjmont.github.io/pqc-vault/es/) · **Documentation:** [cjmont.github.io/pqc-vault](https://cjmont.github.io/pqc-vault/)

[Español](#español) · [English](#english)

---

<!-- status:start -->
> **Estado:** este paquete todavía no está publicado en Maven Central. Por
> ahora se construye desde el repositorio (ver "Construir desde el código").
>
> **Status:** this package is not on Maven Central yet. For now it is built
> from the repository (see "Build from source").
<!-- status:end -->

## Instalación / Install

Maven:

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>0.2.0</version>
</dependency>
```

Gradle:

```kotlin
implementation("io.github.cjmont:pqc-vault:0.2.0")
```

Java 8 o superior. Un solo JAR, sin dependencias. No compila nada en tu
máquina: el JAR trae la librería nativa para Linux (glibc y musl/Alpine), macOS
y Windows, en x64 y arm64.

_Java 8 or newer. One JAR, no dependencies. No compilation on your machine: the
JAR carries the native library for Linux (glibc and musl/Alpine), macOS and
Windows, on x64 and arm64._

---

# Español

Todo son métodos estáticos de `PqcVault`. Las claves, los mensajes cifrados y
las firmas son `byte[]`. Como el cifrado trabaja con bytes, conviertes tu texto
u objeto a bytes antes y después.

### 1. Cifrar y descifrar un mensaje

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class Cifrar {
    public static void main(String[] args) {
        KeyPair claves = PqcVault.generateKeypair();

        byte[] mensaje = "hola mundo".getBytes(StandardCharsets.UTF_8);
        byte[] cifrado = PqcVault.seal(mensaje, claves.publicKey());
        byte[] abierto = PqcVault.open(cifrado, claves.secretKey());

        System.out.println(new String(abierto, StandardCharsets.UTF_8)); // hola mundo
    }
}
```

Entrega la clave pública a quien cifra. Guarda la clave secreta solo donde se
descifra, en un gestor de secretos.

### 2. Cifrar un dato y atarlo a su registro

`aad` son datos asociados: no se guardan en el resultado, pero el mensaje solo
se abre con el mismo valor. Un registro copiado a otra fila se rechaza.

```java
import io.github.cjmont.pqcvault.DecryptionFailedException;
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class CifrarRegistro {
    public static void main(String[] args) {
        KeyPair claves = PqcVault.generateKeypair();

        byte[] iban = "ES9121000418450200051332".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "clientes/842".getBytes(StandardCharsets.UTF_8);

        byte[] cifrado = PqcVault.seal(iban, claves.publicKey(), aad);
        byte[] abierto = PqcVault.open(cifrado, claves.secretKey(), aad);
        System.out.println(new String(abierto, StandardCharsets.UTF_8)); // ES9121000418450200051332

        try {
            PqcVault.open(cifrado, claves.secretKey(), "clientes/843".getBytes(StandardCharsets.UTF_8));
        } catch (DecryptionFailedException error) {
            System.out.println(error.code()); // ERR_PQC_DECRYPTION_FAILED
        }
    }
}
```

### 3. Firmar y verificar

Las firmas usan un par de claves aparte. El contexto dice para qué es la
firma: una firma hecha para un fin no vale para otro.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class Firmar {
    public static void main(String[] args) {
        KeyPair claves = PqcVault.generateSigningKeypair();

        byte[] orden = "transferir 100 EUR".getBytes(StandardCharsets.UTF_8);
        byte[] otra = "transferir 9999 EUR".getBytes(StandardCharsets.UTF_8);
        byte[] pagos = "pagos".getBytes(StandardCharsets.UTF_8);
        byte[] login = "login".getBytes(StandardCharsets.UTF_8);

        byte[] firma = PqcVault.sign(orden, claves.secretKey(), pagos);

        System.out.println(PqcVault.verify(orden, firma, claves.publicKey(), pagos)); // true
        System.out.println(PqcVault.verify(otra, firma, claves.publicKey(), pagos)); // false
        System.out.println(PqcVault.verify(orden, firma, claves.publicKey(), login)); // false
    }
}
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

Todo fallo criptográfico es una `PqcVaultException` (no comprobada) con un
`code()` estable. Cada código tiene además su propia clase, para usarla en un
`catch`:

```java
import io.github.cjmont.pqcvault.InvalidCiphertextException;
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import io.github.cjmont.pqcvault.PqcVaultException;
import java.nio.charset.StandardCharsets;

public class Errores {
    public static void main(String[] args) {
        KeyPair claves = PqcVault.generateKeypair();

        try {
            PqcVault.open("esto no es un mensaje cifrado".getBytes(StandardCharsets.UTF_8), claves.secretKey());
        } catch (InvalidCiphertextException error) {
            System.out.println(error.code()); // ERR_PQC_INVALID_CIPHERTEXT
        }

        try {
            PqcVault.seal(new byte[0], claves.secretKey()); // una clave secreta donde va la pública
        } catch (PqcVaultException error) { // la clase base atrapa cualquiera
            System.out.println(error.code()); // ERR_PQC_INVALID_KEY
        }
    }
}
```

| Clase | `code()` | Significado |
| --- | --- | --- |
| `RejectedKeyException` | `ERR_PQC_INVALID_KEY` | No es una clave del tipo esperado, o no supera la validación. |
| `InvalidCiphertextException` | `ERR_PQC_INVALID_CIPHERTEXT` | No es un mensaje cifrado por pqc-vault. |
| `DecryptionFailedException` | `ERR_PQC_DECRYPTION_FAILED` | Clave equivocada, datos manipulados o `aad` distinto. A propósito no dice cuál (para no dar pistas a un atacante). |
| `MessageTooLargeException` | `ERR_PQC_MESSAGE_TOO_LARGE` | El mensaje es demasiado grande. |
| `ContextTooLongException` | `ERR_PQC_CONTEXT_TOO_LONG` | El contexto supera los 255 bytes. |
| `UnsupportedKeyTypeException` | `ERR_PQC_UNSUPPORTED` | La operación no existe para ese tipo de clave. |
| `RandomnessUnavailableException` | `ERR_PQC_RANDOMNESS_UNAVAILABLE` | Falló el generador aleatorio del sistema. |
| `InternalException` | `ERR_PQC_INTERNAL` | Un fallo inesperado dentro de la librería. |

Los códigos son los mismos que usan los paquetes de Node.js y Python. Un
argumento `null` lanza `NullPointerException` con el nombre del parámetro,
salvo `aad` y el contexto, donde `null` significa "ninguno".

### Recuperar la clave pública y borrar la secreta

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.util.Arrays;

public class RecuperarClave {
    public static void main(String[] args) {
        KeyPair claves = PqcVault.generateKeypair();

        byte[] publica = PqcVault.publicKeyFromSecret(claves.secretKey());
        System.out.println(Arrays.equals(publica, claves.publicKey())); // true

        claves.destroy(); // sobrescribe la clave secreta que guarda el objeto
    }
}
```

`publicKeyFromSecret` sirve con claves de cifrado y con claves de firma
híbridas.

### Hilos

Todos los métodos son seguros entre hilos y bloquean mientras trabajan. No hay
estado compartido ni nada que cerrar. En código reactivo o con hilos
virtuales, llámalos como cualquier otra operación de CPU.

### El mismo formato en Node.js, Python y Rust

Las claves, los mensajes cifrados y las firmas son los mismos bytes que
escriben el paquete de npm, el de PyPI y el crate de Rust. Lo que cifra un
servicio en Java lo abre uno en Node.js, Python o Rust, y al revés.

### La librería nativa

La criptografía corre en una librería nativa escrita en Rust que va dentro del
JAR. En la primera llamada se copia al directorio temporal y se carga.

- **Java 24 o superior:** añade `--enable-native-access=ALL-UNNAMED` al
  arrancar (o `--enable-native-access=io.github.cjmont.pqcvault` si usas el
  module path). Sin esa opción la JVM muestra un aviso.
- **Directorio temporal sin permiso de ejecución** (`noexec`): indica otro con
  `-Dpqcvault.tmpdir=/ruta`.
- **Cargar tu propia copia:** `-Dpqcvault.library.path=/ruta/libpqc_vault_jni.so`.
  Debe ser de la misma versión que el JAR.
- **Alpine:** funciona en una imagen que solo tenga el runtime de Java; no
  necesita paquetes adicionales.

### Notas

- Java no garantiza borrar un `byte[]` de la memoria: el recolector puede
  haberlo copiado. `KeyPair.destroy()` sobrescribe la clave secreta que guarda
  el objeto, y la librería borra sus propias copias; las copias que te
  devuelve `secretKey()` las sobrescribes tú con `Arrays.fill`.
- `toString()` de un par de claves no muestra la clave secreta.
- Para escribir el formato de pqc-vault 0.1.x: `PqcVault.sealV1(datos, clave)`
  y `PqcVault.generateSigningKeypair(SignatureAlgorithm.ML_DSA_65)`.
- Un mensaje cifrado ocupa 1155 bytes más que los datos, y como mucho lo que
  cabe en un array de Java (2 GB).

### Construir desde el código

Hace falta Rust y un JDK 11 o superior:

```bash
cargo build --release -p pqc-vault-jni
cd packages/pqc-vault-java
./mvnw verify -Dpqcvault.library.path=../../target/release/libpqc_vault_jni.so
```

En Windows el archivo es `pqc_vault_jni.dll` y en macOS
`libpqc_vault_jni.dylib`.

---

# English

Everything is a static method of `PqcVault`. Keys, sealed messages and
signatures are `byte[]`. Encryption works on bytes, so you convert your text or
object to bytes before and after.

### 1. Encrypt and decrypt a message

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class Encrypt {
    public static void main(String[] args) {
        KeyPair keys = PqcVault.generateKeypair();

        byte[] message = "hello world".getBytes(StandardCharsets.UTF_8);
        byte[] sealed = PqcVault.seal(message, keys.publicKey());
        byte[] opened = PqcVault.open(sealed, keys.secretKey());

        System.out.println(new String(opened, StandardCharsets.UTF_8)); // hello world
    }
}
```

Give the public key to whoever encrypts. Keep the secret key only where
decryption happens, in a secrets manager.

### 2. Encrypt a value and tie it to its record

`aad` is associated data: it is not stored in the result, but the message only
opens with the same value. A record copied to another row is rejected.

```java
import io.github.cjmont.pqcvault.DecryptionFailedException;
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class EncryptRecord {
    public static void main(String[] args) {
        KeyPair keys = PqcVault.generateKeypair();

        byte[] iban = "ES9121000418450200051332".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "customers/842".getBytes(StandardCharsets.UTF_8);

        byte[] sealed = PqcVault.seal(iban, keys.publicKey(), aad);
        byte[] opened = PqcVault.open(sealed, keys.secretKey(), aad);
        System.out.println(new String(opened, StandardCharsets.UTF_8)); // ES9121000418450200051332

        try {
            PqcVault.open(sealed, keys.secretKey(), "customers/843".getBytes(StandardCharsets.UTF_8));
        } catch (DecryptionFailedException error) {
            System.out.println(error.code()); // ERR_PQC_DECRYPTION_FAILED
        }
    }
}
```

### 3. Sign and verify

Signatures use a separate key pair. The context says what the signature is
for: a signature made for one purpose is not valid for another.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class Sign {
    public static void main(String[] args) {
        KeyPair keys = PqcVault.generateSigningKeypair();

        byte[] order = "transfer 100 EUR".getBytes(StandardCharsets.UTF_8);
        byte[] other = "transfer 9999 EUR".getBytes(StandardCharsets.UTF_8);
        byte[] payments = "payments".getBytes(StandardCharsets.UTF_8);
        byte[] login = "login".getBytes(StandardCharsets.UTF_8);

        byte[] signature = PqcVault.sign(order, keys.secretKey(), payments);

        System.out.println(PqcVault.verify(order, signature, keys.publicKey(), payments)); // true
        System.out.println(PqcVault.verify(other, signature, keys.publicKey(), payments)); // false
        System.out.println(PqcVault.verify(order, signature, keys.publicKey(), login)); // false
    }
}
```

`verify` returns `true` or `false`: always check the result.

### Why "hybrid"?

Every operation combines a classical and a post-quantum algorithm, and an
attacker would have to break **both**:

- **Encryption:** X25519 + ML-KEM-768.
- **Signatures:** Ed25519 + ML-DSA-65. A signature is valid only if both
  halves verify.

You stay protected if a quantum computer breaks classical cryptography, and
also if the new algorithms turn out weaker than expected.

### Errors

Every cryptographic failure is a `PqcVaultException` (unchecked) with a stable
`code()`. Each code also has its own class, to use in a `catch`:

```java
import io.github.cjmont.pqcvault.InvalidCiphertextException;
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import io.github.cjmont.pqcvault.PqcVaultException;
import java.nio.charset.StandardCharsets;

public class Errors {
    public static void main(String[] args) {
        KeyPair keys = PqcVault.generateKeypair();

        try {
            PqcVault.open("this is not a sealed message".getBytes(StandardCharsets.UTF_8), keys.secretKey());
        } catch (InvalidCiphertextException error) {
            System.out.println(error.code()); // ERR_PQC_INVALID_CIPHERTEXT
        }

        try {
            PqcVault.seal(new byte[0], keys.secretKey()); // a secret key where the public key goes
        } catch (PqcVaultException error) { // the base class catches any of them
            System.out.println(error.code()); // ERR_PQC_INVALID_KEY
        }
    }
}
```

| Class | `code()` | Meaning |
| --- | --- | --- |
| `RejectedKeyException` | `ERR_PQC_INVALID_KEY` | Not a key of the expected kind, or it fails validation. |
| `InvalidCiphertextException` | `ERR_PQC_INVALID_CIPHERTEXT` | Not a message sealed by pqc-vault. |
| `DecryptionFailedException` | `ERR_PQC_DECRYPTION_FAILED` | Wrong key, modified data or different `aad`. It deliberately does not say which (so an attacker learns nothing). |
| `MessageTooLargeException` | `ERR_PQC_MESSAGE_TOO_LARGE` | The message is too large. |
| `ContextTooLongException` | `ERR_PQC_CONTEXT_TOO_LONG` | The context is longer than 255 bytes. |
| `UnsupportedKeyTypeException` | `ERR_PQC_UNSUPPORTED` | The operation does not exist for that key type. |
| `RandomnessUnavailableException` | `ERR_PQC_RANDOMNESS_UNAVAILABLE` | The system random generator failed. |
| `InternalException` | `ERR_PQC_INTERNAL` | An unexpected failure inside the library. |

The codes are the ones the Node.js and Python packages use. A `null` argument
throws `NullPointerException` with the parameter's name, except `aad` and the
context, where `null` means "none".

### Recover the public key and wipe the secret key

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.util.Arrays;

public class RecoverKey {
    public static void main(String[] args) {
        KeyPair keys = PqcVault.generateKeypair();

        byte[] publicKey = PqcVault.publicKeyFromSecret(keys.secretKey());
        System.out.println(Arrays.equals(publicKey, keys.publicKey())); // true

        keys.destroy(); // overwrites the secret key the object holds
    }
}
```

`publicKeyFromSecret` works with encryption keys and with hybrid signing keys.

### Threads

Every method is thread safe and blocks while it works. There is no shared
state and nothing to close. In reactive code or with virtual threads, call
them like any other CPU-bound operation.

### The same format in Node.js, Python and Rust

Keys, sealed messages and signatures are the same bytes the npm package, the
PyPI package and the Rust crate write. What a Java service seals, a Node.js,
Python or Rust service opens, and the other way round.

### The native library

The cryptography runs in a native library written in Rust that ships inside
the JAR. On the first call it is copied to the temporary directory and loaded.

- **Java 24 or newer:** add `--enable-native-access=ALL-UNNAMED` to the
  command line (or `--enable-native-access=io.github.cjmont.pqcvault` on the
  module path). Without it the JVM prints a warning.
- **A temporary directory that does not allow execution** (`noexec`): name
  another one with `-Dpqcvault.tmpdir=/path`.
- **Loading your own copy:** `-Dpqcvault.library.path=/path/libpqc_vault_jni.so`.
  It has to be the same version as the JAR.
- **Alpine:** it works on an image that has only a Java runtime; no extra
  packages are needed.

### Notes

- Java does not guarantee that a `byte[]` is erased from memory: the garbage
  collector may have copied it. `KeyPair.destroy()` overwrites the secret key
  the object holds, and the library erases its own copies; the copies
  `secretKey()` hands you are yours to overwrite with `Arrays.fill`.
- `toString()` of a key pair does not show the secret key.
- To write the format of pqc-vault 0.1.x: `PqcVault.sealV1(data, key)` and
  `PqcVault.generateSigningKeypair(SignatureAlgorithm.ML_DSA_65)`.
- A sealed message is 1155 bytes longer than the data, and at most what fits
  in a Java array (2 GB).

### Build from source

Rust and a JDK 11 or newer are needed:

```bash
cargo build --release -p pqc-vault-jni
cd packages/pqc-vault-java
./mvnw verify -Dpqcvault.library.path=../../target/release/libpqc_vault_jni.so
```

On Windows the file is `pqc_vault_jni.dll` and on macOS
`libpqc_vault_jni.dylib`.

---

## Más / More

- Esquema híbrido, formato de los mensajes, tamaños y qué se comprueba en cada
  versión: [repositorio](https://github.com/cjmont/pqc-vault#readme) ·
  _Hybrid scheme, message format, sizes and what is checked on every release:
  [repository](https://github.com/cjmont/pqc-vault#readme)._
- Cambios / Changes: [CHANGELOG.md](https://github.com/cjmont/pqc-vault/blob/main/CHANGELOG.md).
- La misma librería para Node.js, Python y Rust / The same library for Node.js,
  Python and Rust: [npm](https://www.npmjs.com/package/pqc-vault) ·
  [PyPI](https://pypi.org/project/pqc-vault/) ·
  [crates.io](https://crates.io/crates/pqc-vault).
- Reporte de vulnerabilidades / Reporting a vulnerability:
  [SECURITY.md](https://github.com/cjmont/pqc-vault/blob/main/SECURITY.md).

## License

[Apache-2.0](https://github.com/cjmont/pqc-vault/blob/main/LICENSE)
