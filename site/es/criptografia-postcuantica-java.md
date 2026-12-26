---
key: java-guide
slug: criptografia-postcuantica-java
headline: Criptografía postcuántica en Java: ML-KEM y ML-DSA en el JDK
title: Criptografía postcuántica en Java: ML-KEM y ML-DSA en el JDK
description: Qué incluye Java para criptografía postcuántica y desde qué JDK: ML-KEM y ML-DSA con ejemplos que se ejecutan, TLS híbrido y lo que queda en tus manos.
tagline: Qué JDK necesitas, dos ejemplos que se ejecutan y lo que el JDK te deja a ti cuando cifras datos.
about: Java | https://es.wikipedia.org/wiki/Java_(lenguaje_de_programaci%C3%B3n)
---

## Qué incluye Java {#what}

Java tiene los dos algoritmos postcuánticos principales del NIST en el propio JDK, sin ninguna librería adicional, desde el JDK 24. Las piezas llegaron a lo largo de varias versiones:

| Función | Desde | Propuesta |
| --- | --- | --- |
| API de encapsulación de claves, `javax.crypto.KEM` | JDK 21 | JEP 452 |
| ML-KEM (FIPS 203), encapsulación de claves | JDK 24 | JEP 496 |
| ML-DSA (FIPS 204), firmas digitales | JDK 24 | JEP 497 |
| API de derivación de claves con HKDF, `javax.crypto.KDF` | JDK 25 | JEP 510 |
| Intercambio de claves híbrido para TLS 1.3 | JDK 27 | JEP 527 |

El JDK 25 es la primera versión con soporte a largo plazo que se publicó con ellos. En octubre de 2026 ML-KEM y ML-DSA se añadieron también a las dos líneas anteriores con soporte a largo plazo, en las actualizaciones 21.0.13 y 17.0.21. En Java 8, en Java 11 y en las actualizaciones anteriores de Java 17 y 21 los algoritmos no existen: pedir `ML-KEM-768` ahí lanza `NoSuchAlgorithmException`. Para esas versiones los proporciona una librería, como Bouncy Castle o pqc-vault. [Encriptación postcuántica en Java 8, 11, 17 y 21]({{page:java-older}}) tiene un programa que comprueba tu entorno.

## ML-KEM en Java {#mlkem}

ML-KEM es un mecanismo de encapsulación de claves. El remitente usa la clave pública del destinatario para producir un texto cifrado y un secreto compartido, y el destinatario recupera el mismo secreto a partir del texto cifrado. Este programa se ejecuta tal cual en el JDK 24 o superior, con `java MlKemExample.java`.

```java
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

public class MlKemExample {
    public static void main(String[] args) throws Exception {
        // El destinatario crea un par de claves y publica la clave pública.
        KeyPair destinatario = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();

        // El remitente encapsula: un texto cifrado para enviar y un secreto compartido para guardar.
        KEM kem = KEM.getInstance("ML-KEM");
        KEM.Encapsulated enviado = kem.newEncapsulator(destinatario.getPublic()).encapsulate();

        // El destinatario desencapsula el texto cifrado y obtiene el mismo secreto.
        SecretKey recibido = kem.newDecapsulator(destinatario.getPrivate()).decapsulate(enviado.encapsulation());

        System.out.println(enviado.encapsulation().length); // 1088
        System.out.println(Arrays.equals(enviado.key().getEncoded(), recibido.getEncoded())); // true
    }
}
```

El texto cifrado de ML-KEM-768 ocupa 1088 bytes. El secreto compartido todavía no es una clave de cifrado para tus datos: antes pasa por una función de derivación de claves.

![Bytes que se intercambian para acordar una clave con X25519 y con cada conjunto de parámetros de ML-KEM.](figure:key-agreement-bytes)

## ML-DSA en Java {#mldsa}

ML-DSA es la firma postcuántica de FIPS 204. Usa la misma clase `Signature` que las firmas RSA y de curva elíptica, así que el código de firma existente cambia poco.

```java
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;

public class MlDsaExample {
    public static void main(String[] args) throws Exception {
        KeyPair firmante = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        byte[] mensaje = "pago.aprobado po_3301".getBytes(StandardCharsets.UTF_8);

        Signature firmador = Signature.getInstance("ML-DSA");
        firmador.initSign(firmante.getPrivate());
        firmador.update(mensaje);
        byte[] firma = firmador.sign();
        System.out.println(firma.length); // 3309

        Signature verificador = Signature.getInstance("ML-DSA");
        verificador.initVerify(firmante.getPublic());
        verificador.update(mensaje);
        System.out.println(verificador.verify(firma)); // true
    }
}
```

Una firma de ML-DSA-65 ocupa 3309 bytes, frente a los 64 bytes de Ed25519. Comprueba que tus columnas, cabeceras y límites de mensaje tienen sitio para ella.

## De las primitivas a los datos cifrados {#construction}

El JDK te da los algoritmos. Cifrar un registro que se guardará durante años requiere más que llamar a ML-KEM, y estas partes las diseñas tú:

- **Un intercambio clásico junto a ML-KEM.** Los despliegues combinan ML-KEM con X25519, disponible en Java mediante `KeyAgreement`, para que los datos sigan seguros si se rompe uno de los dos.
- **Una derivación de claves que mezcle los dos secretos.** Los dos secretos compartidos entran en HKDF junto con los valores públicos del intercambio, lo que liga la clave a este mensaje y a este destinatario.
- **Un cifrado autenticado.** AES-256-GCM, mediante `Cipher`, cifra los datos y detecta cualquier cambio en ellos.
- **Un formato de mensaje.** Quien lee tiene que saber la versión, los algoritmos y dónde empieza cada parte, hoy y después del próximo cambio.
- **Validación y errores uniformes.** Las claves y las entradas se comprueban antes de usarlas, y todo fallo de descifrado se ve igual desde fuera.

Cómo funciona la combinación, y por qué se hace así, está en [Cifrado híbrido postcuántico]({{page:hybrid-encryption}}).

![Cómo combina pqc-vault X25519 y ML-KEM-768 en una sola clave de AES-256-GCM.](figure:hybrid-key)

## TLS postcuántico en Java {#tls}

El JDK 27 añade el intercambio de claves híbrido a TLS 1.3. X25519MLKEM768 es la primera entrada de la lista por defecto, así que el código que usa las clases de `javax.net.ssl` lo obtiene sin cambios cuando el servidor lo admite.

Eso protege una conexión mientras dura. No protege lo que escribes en una base de datos, una cola o un archivo: los datos guardados necesitan su propio cifrado, como en la sección anterior.

## pqc-vault y Java {#pqc-vault}

pqc-vault es esa construcción, ya hecha y probada, para Node.js, Python, Java y Rust. Los cuatro paquetes escriben el mismo formato, así que un servicio en Java abre lo que selló uno en Node.js, Python o Rust, y al revés.

El paquete de Java es `io.github.cjmont:pqc-vault` en Maven Central: un solo JAR sin dependencias, para Java 8 o superior. No usa las clases ML-KEM y ML-DSA del JDK, así que no depende de la versión del JDK. La guía paso a paso es [Encriptación postcuántica en Java]({{page:java-tutorial}}). [ML-KEM en Java]({{page:java-ml-kem}}) y [ML-DSA en Java]({{page:java-ml-dsa}}) tratan cada algoritmo por separado, y [Encriptación postcuántica en Spring Boot]({{page:java-spring-boot}}) cifra una columna de la base de datos.

Para un servicio en Node.js, Python o Rust, los tutoriales son [Encriptación postcuántica en Node.js]({{page:node-tutorial}}), [Encriptación postcuántica en Python]({{page:python-tutorial}}) y [Encriptación postcuántica en Rust]({{page:rust-tutorial}}).

## Preguntas frecuentes {#faq}

### ¿Java admite criptografía postcuántica?

Sí. ML-KEM (FIPS 203) y ML-DSA (FIPS 204) forman parte del JDK desde el JDK 24, y el intercambio de claves híbrido para TLS 1.3 desde el JDK 27. Java 21 y Java 17 también tienen ML-KEM y ML-DSA, desde las actualizaciones 21.0.13 y 17.0.21. Ahí no hace falta ninguna librería adicional.

### ¿Qué versión de Java necesito para ML-KEM y ML-DSA?

El JDK 24 o superior, o una actualización reciente de una línea anterior con soporte a largo plazo: la 21.0.13 o superior en Java 21, y la 17.0.21 o superior en Java 17. Java 8 y Java 11 no los tienen; ahí los proporciona una librería como Bouncy Castle o pqc-vault.

### ¿ML-KEM en Java es híbrido?

No. El JDK te da ML-KEM solo. Para hacerlo híbrido lo combinas con un intercambio clásico como X25519 y derivas una sola clave de los dos secretos.

### ¿Java usa intercambio de claves postcuántico en TLS?

Desde el JDK 27, TLS 1.3 ofrece por defecto el grupo híbrido X25519MLKEM768. Las versiones anteriores no lo incluyen.

### ¿Existe un paquete de pqc-vault para Java?

Sí: `io.github.cjmont:pqc-vault` en Maven Central, para Java 8 o superior. Es un solo JAR con la librería nativa para Linux, macOS y Windows dentro, y lee y escribe el mismo formato que los paquetes de Node.js, Python y Rust. Un programa en Java también puede usar directamente ML-KEM y ML-DSA del JDK, como muestra esta página.

## Fuentes {#sources}

- OpenJDK, [JEP 452: API de mecanismos de encapsulación de claves](https://openjdk.org/jeps/452) (en inglés)
- OpenJDK, [JEP 496: mecanismo de encapsulación de claves basado en retículos modulares](https://openjdk.org/jeps/496) (en inglés)
- OpenJDK, [JEP 497: algoritmo de firma digital basado en retículos modulares](https://openjdk.org/jeps/497) (en inglés)
- OpenJDK, [JEP 510: API de funciones de derivación de claves](https://openjdk.org/jeps/510) (en inglés)
- OpenJDK, [JEP 527: intercambio de claves híbrido postcuántico para TLS 1.3](https://openjdk.org/jeps/527) (en inglés)
- [Bouncy Castle para Java](https://github.com/bcgit/bc-java) (en inglés)
- NIST, [FIPS 203: estándar del mecanismo de encapsulación de claves basado en retículos modulares](https://csrc.nist.gov/pubs/fips/203/final) (en inglés)
- NIST, [FIPS 204: estándar de firma digital basado en retículos modulares](https://csrc.nist.gov/pubs/fips/204/final) (en inglés)
