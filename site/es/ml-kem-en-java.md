---
key: java-ml-kem
slug: ml-kem-en-java
requires: maven
headline: ML-KEM en Java: cómo cifrar datos con ML-KEM-768
title: ML-KEM en Java: cifrar datos con ML-KEM-768 (Kyber)
description: Usa ML-KEM (Kyber) en Java, paso a paso. Cifra con X25519 y ML-KEM-768 en Java 8 o superior, con código que puedes ejecutar, tamaños de clave y la API KEM del JDK.
tagline: Qué te da ML-KEM, qué no te da, y un ejemplo completo en Java que cifra con ML-KEM-768.
about: Kyber | https://en.wikipedia.org/wiki/Kyber
---

## Qué hace ML-KEM {#what}

ML-KEM es el mecanismo de encapsulación de claves que el NIST estandarizó en FIPS 203. Viene del algoritmo llamado Kyber. El remitente usa la clave pública del destinatario para producir dos cosas: un texto cifrado que envía y un secreto compartido de 32 bytes que se queda. El destinatario obtiene el mismo secreto a partir del texto cifrado con su clave secreta. No se conoce ningún ataque cuántico contra él.

ML-KEM no cifra tus datos. Acuerda un secreto, y un cifrado como AES-256-GCM cifra los datos con una clave derivada de ese secreto. Un código que usa solo ML-KEM es la mitad de un esquema de cifrado.

| Conjunto de parámetros | Clave pública | Texto cifrado | Secreto compartido | Categoría de seguridad del NIST |
| --- | --- | --- | --- | --- |
| ML-KEM-512 | 800 bytes | 768 bytes | 32 bytes | 1 |
| ML-KEM-768 | 1184 bytes | 1088 bytes | 32 bytes | 3 |
| ML-KEM-1024 | 1568 bytes | 1568 bytes | 32 bytes | 5 |

![Bytes que se intercambian para acordar una clave con X25519 y con cada conjunto de parámetros de ML-KEM.](figure:key-agreement-bytes)

## Tres formas de usar ML-KEM en Java {#options}

| | Versión de Java | Qué obtienes |
| --- | --- | --- |
| El JDK (`javax.crypto.KEM`) | JDK 24 o superior, Java 21 desde 21.0.13, Java 17 desde 17.0.21 | La primitiva ML-KEM. Tú añades el intercambio clásico, la derivación de la clave, el cifrado y el formato. |
| Bouncy Castle | Java 8 o superior, Bouncy Castle 1.79 o superior | La primitiva ML-KEM como proveedor de seguridad. Tú añades las mismas piezas. |
| pqc-vault | Java 8 o superior | Cifrado completo en una llamada: X25519 y ML-KEM-768 juntos, HKDF-SHA256 y AES-256-GCM, en un formato con versión. |

Esta página usa pqc-vault para cifrar y enseña la primitiva del JDK al final, para que veas qué hace cada una.

## Paso 1: añadir la dependencia {#install}

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>{{version}}</version>
</dependency>
```

Con Gradle: `implementation("io.github.cjmont:pqc-vault:{{version}}")`. Es un solo JAR sin dependencias, para Java 8 o superior.

## Paso 2: cifrar con ML-KEM-768 {#encrypt}

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class CifrarConMlKem {
    public static void main(String[] args) {
        // El destinatario crea el par de claves una vez. La clave pública contiene
        // una clave X25519 y una clave de encapsulación ML-KEM-768.
        KeyPair destinatario = PqcVault.generateKeypair();
        System.out.println(destinatario.publicKey().length); // 1222

        // El remitente solo necesita la clave pública.
        byte[] datos = "tarjeta terminada en 4242".getBytes(StandardCharsets.UTF_8);
        byte[] sellado = PqcVault.seal(datos, destinatario.publicKey());
        System.out.println(sellado.length - datos.length); // 1155

        // El destinatario desencapsula y descifra con la clave secreta.
        byte[] abierto = PqcVault.open(sellado, destinatario.secretKey());
        System.out.println(new String(abierto, StandardCharsets.UTF_8)); // tarjeta terminada en 4242
    }
}
```

`seal` es el lado del remitente: encapsula hacia la clave pública y cifra los datos. `open` es el lado del destinatario: desencapsula con la clave secreta y descifra. El mensaje sellado lleva todo lo que el destinatario necesita, así que guardas o envías un solo arreglo de bytes.

## Qué pasa dentro de una llamada {#inside}

1. `seal` comprueba la clave pública, como exige FIPS 203 para una clave de encapsulación.
2. Ejecuta un intercambio X25519 con una clave efímera nueva y una encapsulación ML-KEM-768. Eso da dos secretos compartidos.
3. HKDF-SHA256 deriva una sola clave de AES-256-GCM a partir de los dos secretos, el texto cifrado de ML-KEM, la clave efímera y la clave pública del destinatario.
4. AES-256-GCM cifra los datos y los autentica.

![Cómo combina pqc-vault X25519 y ML-KEM-768 en una sola clave de AES-256-GCM.](figure:hybrid-key)

El resultado ocupa 1155 bytes más que los datos: una cabecera de 7 bytes, la clave efímera X25519 (32 bytes), el texto cifrado de ML-KEM-768 (1088 bytes), el nonce (12 bytes) y la etiqueta de autenticación (16 bytes).

La mitad X25519 está ahí a propósito. ML-KEM es un estándar joven. Si se le encuentra una debilidad, los datos siguen protegidos por X25519, y si una computadora cuántica rompe X25519, los datos siguen protegidos por ML-KEM. Un atacante tiene que romper los dos.

## Paso 3: un par de claves, muchos registros {#records}

El par de claves se crea una vez y sirve para todos los registros. Cada llamada ejecuta una encapsulación nueva, así que dos registros nunca comparten clave.

```java
import io.github.cjmont.pqcvault.DecryptionFailedException;
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class RegistrosConMlKem {
    public static void main(String[] args) {
        KeyPair destinatario = PqcVault.generateKeypair();
        byte[] datos = "el mismo texto".getBytes(StandardCharsets.UTF_8);

        // Cada llamada ejecuta una encapsulación nueva, así que los mismos datos dan bytes distintos.
        byte[] primero = PqcVault.seal(datos, destinatario.publicKey());
        byte[] segundo = PqcVault.seal(datos, destinatario.publicKey());
        System.out.println(Arrays.equals(primero, segundo)); // false

        // Otro par de claves no puede abrirlo.
        KeyPair otro = PqcVault.generateKeypair();
        try {
            PqcVault.open(primero, otro.secretKey());
        } catch (DecryptionFailedException error) {
            System.out.println(error.code()); // ERR_PQC_DECRYPTION_FAILED
        }
    }
}
```

Como la salida es distinta cada vez, no puedes buscar ni comparar valores cifrados. Dos registros iguales parecen no tener relación, que es lo que se espera de un cifrado.

## La primitiva ML-KEM del JDK {#jdk}

El JDK tiene ML-KEM detrás de la clase `javax.crypto.KEM`, desde el JDK 24 y en las actualizaciones actuales de Java 21 y 17. Esto es la primitiva sola: termina con un secreto compartido, y todavía no se ha cifrado nada.

```java
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

public class MlKemDelJdk {
    public static void main(String[] args) throws Exception {
        KeyPair destinatario = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();

        KEM kem = KEM.getInstance("ML-KEM");
        KEM.Encapsulated enviado = kem.newEncapsulator(destinatario.getPublic()).encapsulate();
        SecretKey recibido = kem.newDecapsulator(destinatario.getPrivate()).decapsulate(enviado.encapsulation());

        System.out.println(enviado.encapsulation().length); // 1088
        System.out.println(enviado.key().getEncoded().length); // 32
        System.out.println(Arrays.equals(enviado.key().getEncoded(), recibido.getEncoded())); // true
    }
}
```

Para convertir eso en cifrado todavía tienes que añadir el intercambio X25519, derivar la clave del cifrado a partir de los dos secretos, cifrar con un cifrado autenticado y definir cómo se guardan las piezas. [Criptografía postcuántica en Java]({{page:java-guide}}) recorre las clases del JDK, y [Cifrado híbrido postcuántico]({{page:hybrid-encryption}}) explica por qué se combinan los dos intercambios.

## Tamaños con los que contar {#sizes}

| | Bytes |
| --- | --- |
| Clave pública (X25519 y ML-KEM-768) | 1222 |
| Clave secreta | 2438 |
| Mensaje sellado | datos + 1155 |

Una columna de base de datos para un valor sellado necesita la longitud de los datos más 1155 bytes. Como texto base64 ocupa un tercio más.

## Preguntas frecuentes {#faq}

### ¿Cómo uso ML-KEM en Java?

En un JDK que lo incluya, usa `KeyPairGenerator.getInstance("ML-KEM-768")` y `KEM.getInstance("ML-KEM")`. En cualquier Java desde la versión 8, añade `io.github.cjmont:pqc-vault` y llama a `PqcVault.seal(data, publicKey)` y `PqcVault.open(sealed, secretKey)`, que cifran con X25519 y ML-KEM-768 juntos.

### ¿ML-KEM es lo mismo que Kyber?

ML-KEM es el estándar que salió de Kyber. FIPS 203 cambió detalles del algoritmo, así que los dos no son interoperables. El código nuevo debe usar ML-KEM. [ML-KEM y Kyber]({{page:ml-kem}}) enumera lo que cambió.

### ¿ML-KEM puede cifrar datos directamente?

No. ML-KEM produce un secreto compartido. Los datos se cifran con un cifrado simétrico, como AES-256-GCM, con una clave derivada de ese secreto.

### ¿Qué versión de Java tiene ML-KEM?

Lo añadió el JDK 24. Java 21 lo tiene desde la actualización 21.0.13 y Java 17 desde la 17.0.21, las dos de octubre de 2026. Java 8, Java 11 y las actualizaciones anteriores de 17 y 21 no lo tienen; ahí lo proporciona una librería como pqc-vault o Bouncy Castle. [Encriptación postcuántica en Java 8, 11, 17 y 21]({{page:java-older}}) enseña a comprobar tu entorno.

### ¿Qué conjunto de parámetros de ML-KEM debo usar?

ML-KEM-768 es la elección habitual: categoría de seguridad 3 del NIST, comparable a AES-192. pqc-vault usa ML-KEM-768 y siempre lo combina con X25519.

### ¿ML-KEM-768 es seguro frente a las computadoras cuánticas?

No se conoce ningún ataque cuántico contra ML-KEM-768, y el NIST lo sitúa en la categoría de seguridad 3. Por eso se combina con X25519 en lugar de sustituirlo: los datos siguen protegidos si cualquiera de los dos resiste.

## Fuentes {#sources}

- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- OpenJDK, [JEP 452: Key Encapsulation Mechanism API](https://openjdk.org/jeps/452)
- OpenJDK, [JEP 496: Quantum-Resistant Module-Lattice-Based Key Encapsulation Mechanism](https://openjdk.org/jeps/496)
- [pqc-vault en Maven Central](https://central.sonatype.com/artifact/io.github.cjmont/pqc-vault)
- [Encriptación postcuántica en Java]({{page:java-tutorial}}): el tutorial paso a paso de toda la librería
