---
key: java-tutorial
slug: encriptacion-postcuantica-java
requires: maven
headline: Encriptación postcuántica en Java: tutorial paso a paso
title: Encriptación postcuántica en Java: tutorial paso a paso
description: Cifra y firma datos en Java con criptografía postcuántica. Añade pqc-vault desde Maven Central, sella un registro con ML-KEM-768, gestiona errores y firma con ML-DSA-65.
tagline: De la dependencia de Maven a registros cifrados y mensajes firmados, con código que puedes copiar y ejecutar.
about: Java | https://es.wikipedia.org/wiki/Java_(lenguaje_de_programaci%C3%B3n)
---

## Qué vas a construir {#goal}

Un pequeño programa en Java que cifra un registro para que solo lo lea quien tiene la clave secreta, rechaza un registro que se movió o se modificó, y firma un mensaje. El cifrado es híbrido postcuántico: X25519 y ML-KEM-768 acuerdan la clave, y AES-256-GCM cifra los datos. Necesitas Java 8 o superior.

## Paso 1: añadir la dependencia {#install}

Con Maven:

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>{{version}}</version>
</dependency>
```

Con Gradle:

```kotlin
implementation("io.github.cjmont:pqc-vault:{{version}}")
```

Es un solo JAR sin dependencias. La criptografía corre en una librería nativa que va dentro del JAR para Linux (glibc y musl, así que funciona en Alpine), macOS y Windows, en x64 y arm64, de modo que no se compila nada ni hay que instalar nada más. Todo son métodos estáticos de la clase `PqcVault`.

## Paso 2: crear un par de claves {#keys}

Un par de claves tiene una clave pública, que cifra, y una clave secreta, que descifra. Créalo una vez y guarda las dos mitades en sitios distintos.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.util.Arrays;
import java.util.Base64;

public class Claves {
    public static void main(String[] args) {
        KeyPair claves = PqcVault.generateKeypair();
        byte[] clavePublica = claves.publicKey();
        byte[] claveSecreta = claves.secretKey();
        System.out.println(clavePublica.length + " " + claveSecreta.length); // 1222 2438

        // Las claves son bytes. Guárdalas como texto base64, por ejemplo en un gestor de secretos.
        String guardada = Base64.getEncoder().encodeToString(claveSecreta);
        byte[] recuperada = Base64.getDecoder().decode(guardada);

        // La clave pública siempre se puede recalcular a partir de la secreta.
        System.out.println(Arrays.equals(PqcVault.publicKeyFromSecret(recuperada), clavePublica)); // true
    }
}
```

Entrega la clave pública a todos los servicios que escriben datos. Guarda la clave secreta solo donde se leen, en un gestor de secretos o en un servicio de gestión de claves, y nunca en el repositorio.

## Paso 3: cifrar y descifrar un registro {#encrypt}

`seal` cifra para la clave pública y `open` descifra con la clave secreta. Los datos asociados, `aad`, dicen a qué lugar pertenece el registro. No se guardan en el resultado, pero el registro solo se abre con el mismo valor.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class SellarRegistro {
    public static void main(String[] args) {
        KeyPair claves = PqcVault.generateKeypair();

        String json = "{\"nombre\":\"Ada Lovelace\",\"iban\":\"ES9121000418450200051332\"}";
        byte[] registro = json.getBytes(StandardCharsets.UTF_8);
        byte[] aad = "clientes/842".getBytes(StandardCharsets.UTF_8);

        byte[] sellado = PqcVault.seal(registro, claves.publicKey(), aad);
        System.out.println(sellado.length - registro.length); // 1155

        // Guarda `sellado` en una columna binaria, o como texto base64.
        byte[] abierto = PqcVault.open(sellado, claves.secretKey(), aad);
        System.out.println(new String(abierto, StandardCharsets.UTF_8).equals(json)); // true
    }
}
```

Los métodos reciben y devuelven `byte[]` y nunca modifican sus argumentos. El texto y los objetos se convierten a bytes antes de sellar y de vuelta después de abrir.

![Los bytes de un mensaje sellado por pqc-vault. La sobrecarga fija es de 1155 bytes.](figure:sealed-message)

## Paso 4: gestionar los fallos {#errors}

Todo fallo es una subclase de `PqcVaultException`, una excepción no comprobada con un `code()` estable. `open` lanza la misma excepción para una clave equivocada, un mensaje modificado y unos datos asociados distintos, así que un atacante no aprende nada de la diferencia.

```java
import io.github.cjmont.pqcvault.DecryptionFailedException;
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class Rechazar {
    public static void main(String[] args) {
        KeyPair claves = PqcVault.generateKeypair();
        byte[] saldo = "saldo 1250,00".getBytes(StandardCharsets.UTF_8);
        byte[] sellado = PqcVault.seal(saldo, claves.publicKey(), "cuentas/7".getBytes(StandardCharsets.UTF_8));

        try {
            // El registro se copió a otra cuenta.
            PqcVault.open(sellado, claves.secretKey(), "cuentas/8".getBytes(StandardCharsets.UTF_8));
        } catch (DecryptionFailedException error) {
            System.out.println("rechazado " + error.code()); // rechazado ERR_PQC_DECRYPTION_FAILED
        }
    }
}
```

Un argumento `null` lanza `NullPointerException` con el nombre del parámetro. Los datos asociados y el contexto de la firma son la excepción: ahí `null` significa ninguno.

## Paso 5: firmar y verificar {#sign}

Las firmas usan un par de claves aparte. También son híbridas: Ed25519 y ML-DSA-65, y las dos deben verificar.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class FirmarEvento {
    public static void main(String[] args) {
        KeyPair claves = PqcVault.generateSigningKeypair();
        byte[] mensaje = "{\"evento\":\"pago.aprobado\",\"id\":\"po_3301\"}".getBytes(StandardCharsets.UTF_8);
        byte[] webhook = "webhook".getBytes(StandardCharsets.UTF_8);
        byte[] factura = "factura".getBytes(StandardCharsets.UTF_8);

        byte[] firma = PqcVault.sign(mensaje, claves.secretKey(), webhook);
        System.out.println(firma.length); // 3379

        System.out.println(PqcVault.verify(mensaje, firma, claves.publicKey(), webhook)); // true
        System.out.println(PqcVault.verify(mensaje, firma, claves.publicKey(), factura)); // false
    }
}
```

`verify` devuelve `false` cuando una firma no verifica. No lanza una excepción, así que comprueba su resultado.

## Hilos {#threads}

Los métodos son seguros entre hilos y bloqueantes. No hay estado compartido, ni instancia que crear, ni nada que cerrar, así que un grupo de hilos puede llamarlos directamente.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;

public class EnParalelo {
    public static void main(String[] args) {
        KeyPair claves = PqcVault.generateKeypair();
        byte[] datos = "hola".getBytes(StandardCharsets.UTF_8);

        CompletableFuture<byte[]> abierto = CompletableFuture
                .supplyAsync(() -> PqcVault.seal(datos, claves.publicKey()))
                .thenApply(sellado -> PqcVault.open(sellado, claves.secretKey()));

        System.out.println(new String(abierto.join(), StandardCharsets.UTF_8)); // hola
    }
}
```

## La librería nativa {#native}

La primera llamada extrae la librería nativa del JAR al directorio temporal y la carga. Conviene saber tres cosas antes de desplegar:

- **Java 24 y superiores** avisan cuando una librería carga código nativo. Arranca la aplicación con `--enable-native-access=ALL-UNNAMED`, o con `--enable-native-access=io.github.cjmont.pqcvault` si el JAR está en el module path.
- **Un directorio temporal montado sin permiso de ejecución** no puede cargar una librería. Indica otro directorio con `-Dpqcvault.tmpdir=/ruta`.
- **Android no está admitido.** El JAR trae librerías para Linux, macOS y Windows.

## El mismo formato en Node.js, Python y Rust {#interop}

El paquete de Java, el de npm, el de Python y el crate de Rust son el mismo código Rust por debajo y escriben los mismos bytes. Un registro sellado en Java se abre en Node.js, en Python y en Rust, y una firma hecha en uno verifica en los otros. El repositorio lo prueba con vectores fijos que todos los paquetes deben leer.

Los pasos son los mismos en los otros lenguajes: [Encriptación postcuántica en Node.js]({{page:node-tutorial}}), [Encriptación postcuántica en Python]({{page:python-tutorial}}) y [Encriptación postcuántica en Rust]({{page:rust-tutorial}}).

## ¿Y el JDK? {#builtin}

El JDK tiene ML-KEM y ML-DSA desde JDK 24 (y en Java 21 y 17 desde las actualizaciones 21.0.13 y 17.0.21), e intercambio de claves híbrido para TLS 1.3 desde JDK 27. [Criptografía postcuántica en Java]({{page:java-guide}}) enseña a usarlos. Son las primitivas: una encapsulación de claves y una firma.

Para cifrar un registro que estará años en una base de datos hace falta más que una primitiva: el intercambio clásico junto al postcuántico, una clave derivada de los dos, un cifrado autenticado, un formato con versión y las comprobaciones de cada entrada. pqc-vault es esa construcción, funciona en Java 8 y superiores, y lo que escribe lo leen servicios hechos en otros lenguajes.

## Más tutoriales de Java {#more}

Cada una de estas páginas toma una tarea y la resuelve con código que se ejecuta:

- [ML-KEM en Java]({{page:java-ml-kem}}): qué hace una llamada a `seal` con ML-KEM-768, y la API KEM del JDK al lado.
- [ML-DSA en Java]({{page:java-ml-dsa}}): firmas con contexto, un webhook que se verifica, y ML-DSA-65 por separado.
- [Cifrar un archivo en Java]({{page:java-file}}): un archivo pequeño en una llamada, uno grande por partes y un archivo firmado.
- [Encriptación postcuántica en Spring Boot]({{page:java-spring-boot}}): una columna JPA cifrada, de un proyecto de ejemplo con pruebas.
- [Java 8, 11, 17 y 21]({{page:java-older}}): qué versiones tienen ML-KEM y ML-DSA, y cómo cifrar en todas ellas.
- [Rotación de claves en Java]({{page:java-key-rotation}}): identificadores de clave, recifrado y retirada de una clave sin parar el servicio.

## Antes de producción {#production}

- **Separa las claves.** Los servicios que solo escriben datos necesitan la clave pública. Solo el servicio que lee tiene la clave secreta.
- **Pon nombre a tus claves.** Guarda un identificador de clave junto a cada registro sellado, para poder rotar las claves.
- **Liga los registros a su lugar.** Usa los datos asociados para el inquilino, la tabla y la fila.
- **Cuenta con los tamaños.** Un registro sellado ocupa 1155 bytes más que los datos, y una firma ocupa 3379 bytes.
- **No registres secretos.** Nunca escribas claves secretas ni datos descifrados en los logs. Un par de claves imprime su mitad secreta como oculta, y `destroy()` sobrescribe la copia que guarda, pero custodiar los arrays que recibes es cosa tuya.

## Preguntas frecuentes {#faq}

### ¿Cómo cifro datos con ML-KEM en Java?

Añade la dependencia `io.github.cjmont:pqc-vault`, crea un par de claves con `PqcVault.generateKeypair()` y llama a `PqcVault.seal(data, publicKey)`. Para descifrar, llama a `PqcVault.open(sealed, secretKey)`. La clave se acuerda con X25519 y ML-KEM-768 a la vez y los datos se cifran con AES-256-GCM.

### ¿Qué versiones de Java y qué plataformas admite pqc-vault?

Java 8 y superiores, en Linux (glibc y musl), macOS y Windows, en x64 y arm64. Un solo JAR trae la librería nativa de las ocho plataformas. Android no está admitido.

### ¿Necesito Rust o un compilador de C para usarlo?

No. La librería nativa ya está compilada y va dentro del JAR. Se extrae y se carga en la primera llamada.

### ¿Es seguro entre hilos?

Sí. Todos los métodos son estáticos y no comparten estado. Son bloqueantes, así que en código asíncrono ejecútalos en un grupo de hilos.

### ¿Java puede abrir datos que cifró Node.js, Python o Rust?

Sí. Los cuatro paquetes escriben el mismo formato, así que los datos sellados por cualquiera de ellos se abren en los otros con las mismas claves, y las firmas verifican entre ellos.

### ¿Los datos están seguros frente a las computadoras cuánticas?

La clave se acuerda con X25519 y ML-KEM-768 a la vez, y no se conoce ningún ataque cuántico contra ML-KEM-768. Un atacante tiene que romper los dos para leer los datos.

## Fuentes {#sources}

- [Documentación de pqc-vault]({{page:index}}): la API completa, los tamaños y los códigos de error
- [pqc-vault en Maven Central](https://central.sonatype.com/artifact/io.github.cjmont/pqc-vault)
- OpenJDK, [JEP 472: preparación para restringir el uso de JNI](https://openjdk.org/jeps/472) (en inglés)
- OpenJDK, [JEP 496: mecanismo de encapsulación de claves basado en retículos modulares](https://openjdk.org/jeps/496) (en inglés)
- NIST, [FIPS 203: estándar del mecanismo de encapsulación de claves basado en retículos modulares](https://csrc.nist.gov/pubs/fips/203/final) (en inglés)
- NIST, [FIPS 204: estándar de firma digital basado en retículos modulares](https://csrc.nist.gov/pubs/fips/204/final) (en inglés)
