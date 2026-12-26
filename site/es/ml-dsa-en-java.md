---
key: java-ml-dsa
slug: ml-dsa-en-java
requires: maven
headline: ML-DSA en Java: cómo firmar y verificar con ML-DSA-65
title: ML-DSA en Java: firmar y verificar con ML-DSA-65 (Dilithium)
description: Firma y verifica en Java con ML-DSA (Dilithium). Firmas híbridas Ed25519 y ML-DSA-65 en Java 8 o superior, un ejemplo de webhook, los tamaños y la API del JDK.
tagline: Firmas digitales postcuánticas en Java, de la primera firma a un webhook que puedes verificar.
about: Digital signature | https://en.wikipedia.org/wiki/Digital_signature
---

## Qué hace ML-DSA {#what}

ML-DSA es el algoritmo de firma digital que el NIST estandarizó en FIPS 204. Viene del algoritmo llamado Dilithium. Quien tiene la clave secreta firma un mensaje, y cualquiera con la clave pública comprueba que el mensaje es el que se firmó y que se firmó con esa clave. No se conoce ningún ataque cuántico contra él.

| Conjunto de parámetros | Clave pública | Firma | Categoría de seguridad del NIST |
| --- | --- | --- | --- |
| ML-DSA-44 | 1312 bytes | 2420 bytes | 2 |
| ML-DSA-65 | 1952 bytes | 3309 bytes | 3 |
| ML-DSA-87 | 2592 bytes | 4627 bytes | 5 |

![Tamaño de las firmas en bytes: Ed25519 y RSA-2048 junto a Falcon, ML-DSA y SLH-DSA.](figure:signature-sizes)

## Tres formas de firmar con ML-DSA en Java {#options}

| | Versión de Java | Qué obtienes |
| --- | --- | --- |
| El JDK (`java.security.Signature`) | JDK 24 o superior, Java 21 desde 21.0.13, Java 17 desde 17.0.21 | ML-DSA solo. |
| Bouncy Castle | Java 8 o superior, Bouncy Castle 1.79 o superior | ML-DSA solo, como proveedor de seguridad. |
| pqc-vault | Java 8 o superior | Una firma híbrida, Ed25519 y ML-DSA-65 juntos, con un contexto y un formato con versión. |

## Paso 1: añadir la dependencia {#install}

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>{{version}}</version>
</dependency>
```

Con Gradle: `implementation("io.github.cjmont:pqc-vault:{{version}}")`. Es un solo JAR sin dependencias, para Java 8 o superior.

## Paso 2: firmar y verificar {#sign}

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class FirmarYVerificar {
    public static void main(String[] args) {
        // El firmante crea el par de claves una vez y publica la clave pública.
        KeyPair firmante = PqcVault.generateSigningKeypair();
        System.out.println(firmante.publicKey().length + " " + firmante.secretKey().length); // 1990 70

        byte[] orden = "transferir 1000 EUR a ES91".getBytes(StandardCharsets.UTF_8);
        byte[] firma = PqcVault.sign(orden, firmante.secretKey());
        System.out.println(firma.length); // 3379

        System.out.println(PqcVault.verify(orden, firma, firmante.publicKey())); // true

        // Un carácter cambiado y la firma ya no verifica.
        byte[] cambiada = "transferir 9000 EUR a ES91".getBytes(StandardCharsets.UTF_8);
        System.out.println(PqcVault.verify(cambiada, firma, firmante.publicKey())); // false
    }
}
```

La firma es híbrida: una firma Ed25519 y una firma ML-DSA-65 sobre el mismo mensaje, y `verify` devuelve `true` solo cuando las dos son válidas. Un falsificador tiene que romper los dos algoritmos.

`verify` devuelve `false` para una firma que no verifica, también si tiene una longitud incorrecta. No lanza una excepción, así que comprueba siempre su resultado. Una clave pública que no es una clave válida sí lanza `RejectedKeyException`.

## Paso 3: decir para qué es la firma {#context}

Un contexto es una etiqueta de hasta 255 bytes que queda ligada a la firma. Hay que dar el mismo contexto a `verify`. Impide que una firma hecha para un propósito se acepte para otro.

```java
import io.github.cjmont.pqcvault.ContextTooLongException;
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class FirmarConContexto {
    public static void main(String[] args) {
        KeyPair firmante = PqcVault.generateSigningKeypair();
        byte[] mensaje = "usuario 842".getBytes(StandardCharsets.UTF_8);
        byte[] acceso = "acceso/v1".getBytes(StandardCharsets.UTF_8);
        byte[] pago = "pago/v1".getBytes(StandardCharsets.UTF_8);

        byte[] firma = PqcVault.sign(mensaje, firmante.secretKey(), acceso);
        System.out.println(PqcVault.verify(mensaje, firma, firmante.publicKey(), acceso)); // true
        System.out.println(PqcVault.verify(mensaje, firma, firmante.publicKey(), pago)); // false
        System.out.println(PqcVault.verify(mensaje, firma, firmante.publicKey())); // false

        try {
            PqcVault.sign(mensaje, firmante.secretKey(), new byte[PqcVault.MAX_CONTEXT_LENGTH + 1]);
        } catch (ContextTooLongException error) {
            System.out.println(error.code()); // ERR_PQC_CONTEXT_TOO_LONG
        }
    }
}
```

## Paso 4: verificar un webhook {#webhook}

Un uso habitual: un servicio envía un evento por HTTP y firma el cuerpo. El receptor tiene la clave pública del remitente y rechaza toda petición cuya firma no verifique.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class VerificarWebhook {
    private static final byte[] CONTEXTO = "webhook/v1".getBytes(StandardCharsets.UTF_8);

    // El remitente firma los bytes exactos del cuerpo y envía la firma en una cabecera, en base64.
    static boolean aceptar(byte[] cuerpo, String cabeceraFirma, byte[] clavePublicaRemitente) {
        byte[] firma;
        try {
            firma = Base64.getDecoder().decode(cabeceraFirma);
        } catch (IllegalArgumentException noEsBase64) {
            return false;
        }
        return PqcVault.verify(cuerpo, firma, clavePublicaRemitente, CONTEXTO);
    }

    public static void main(String[] args) {
        KeyPair remitente = PqcVault.generateSigningKeypair();
        byte[] cuerpo = "{\"evento\":\"pago.aprobado\",\"importe\":1000}".getBytes(StandardCharsets.UTF_8);
        String cabecera = Base64.getEncoder().encodeToString(PqcVault.sign(cuerpo, remitente.secretKey(), CONTEXTO));

        System.out.println(aceptar(cuerpo, cabecera, remitente.publicKey())); // true

        byte[] cambiado = "{\"evento\":\"pago.aprobado\",\"importe\":9000}".getBytes(StandardCharsets.UTF_8);
        System.out.println(aceptar(cambiado, cabecera, remitente.publicKey())); // false
        System.out.println(aceptar(cuerpo, "esto no es una firma", remitente.publicKey())); // false
    }
}
```

Tres detalles importan en un receptor real:

- **Verifica los bytes que llegaron.** Lee el cuerpo sin procesar y verifícalo antes de interpretarlo. Un JSON que se interpreta y se vuelve a escribir ya no son los mismos bytes.
- **Cuenta con el tamaño de la cabecera.** Una firma ocupa 3379 bytes, que son 4508 caracteres en base64. Comprueba que tu servidor HTTP y tus proxies aceptan una cabecera de ese tamaño, o envía la firma en el cuerpo.
- **Una firma no caduca.** Para impedir que una petición antigua se envíe de nuevo, pon una marca de tiempo o un identificador único dentro del cuerpo firmado y compruébalo.

## ML-DSA-65 solo {#ml-dsa-only}

Lo predeterminado es la firma híbrida. Las claves de ML-DSA-65 solo existen para datos que tienen que ser interoperables con claves de pqc-vault 0.1.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import io.github.cjmont.pqcvault.SignatureAlgorithm;
import java.nio.charset.StandardCharsets;

public class SoloMlDsa {
    public static void main(String[] args) {
        KeyPair firmante = PqcVault.generateSigningKeypair(SignatureAlgorithm.ML_DSA_65);
        byte[] mensaje = "version 4.2.0".getBytes(StandardCharsets.UTF_8);

        byte[] firma = PqcVault.sign(mensaje, firmante.secretKey());
        System.out.println(firmante.publicKey().length + " " + firma.length); // 1958 3315
        System.out.println(PqcVault.verify(mensaje, firma, firmante.publicKey())); // true
    }
}
```

`sign` y `verify` leen el algoritmo de la clave, así que las mismas llamadas sirven para los dos tipos de clave.

## La primitiva ML-DSA del JDK {#jdk}

El JDK firma con ML-DSA mediante la clase `java.security.Signature` que usa para todos los demás algoritmos, desde el JDK 24 y en las actualizaciones actuales de Java 21 y 17.

```java
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;

public class MlDsaDelJdk {
    public static void main(String[] args) throws Exception {
        KeyPair firmante = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        byte[] mensaje = "version 4.2.0".getBytes(StandardCharsets.UTF_8);

        Signature firmar = Signature.getInstance("ML-DSA");
        firmar.initSign(firmante.getPrivate());
        firmar.update(mensaje);
        byte[] firma = firmar.sign();
        System.out.println(firma.length); // 3309

        Signature verificar = Signature.getInstance("ML-DSA");
        verificar.initVerify(firmante.getPublic());
        verificar.update(mensaje);
        System.out.println(verificar.verify(firma)); // true
    }
}
```

Eso es ML-DSA solo. Una firma hecha así no es una firma de pqc-vault, y la una no verifica a la otra. [Criptografía postcuántica en Java]({{page:java-guide}}) cubre las clases del JDK.

## Tamaños con los que contar {#sizes}

| | Clave pública | Clave secreta | Firma |
| --- | --- | --- | --- |
| Híbrida (Ed25519 y ML-DSA-65) | 1990 bytes | 70 bytes | 3379 bytes |
| ML-DSA-65 solo | 1958 bytes | 4038 bytes | 3315 bytes |

## Preguntas frecuentes {#faq}

### ¿Cómo firmo datos con ML-DSA en Java?

En un JDK que lo incluya, usa `KeyPairGenerator.getInstance("ML-DSA-65")` y `Signature.getInstance("ML-DSA")`. En cualquier Java desde la versión 8, añade `io.github.cjmont:pqc-vault`, crea las claves con `PqcVault.generateSigningKeypair()`, firma con `PqcVault.sign(message, secretKey)` y comprueba con `PqcVault.verify(message, signature, publicKey)`. Esa firma es Ed25519 y ML-DSA-65 juntos.

### ¿ML-DSA es lo mismo que Dilithium?

ML-DSA es el estándar que salió de Dilithium. FIPS 204 cambió detalles del algoritmo, así que las firmas de las versiones anteriores de Dilithium no verifican como ML-DSA.

### ¿Qué versión de Java tiene ML-DSA?

Lo añadió el JDK 24. Java 21 lo tiene desde la actualización 21.0.13 y Java 17 desde la 17.0.21, las dos de octubre de 2026. Java 8, Java 11 y las actualizaciones anteriores de 17 y 21 no lo tienen; ahí lo proporciona una librería como pqc-vault o Bouncy Castle. [Encriptación postcuántica en Java 8, 11, 17 y 21]({{page:java-older}}) enseña a comprobar tu entorno.

### ¿Por qué una firma ML-DSA es tan grande?

Los problemas matemáticos que resisten a las computadoras cuánticas necesitan claves y firmas más grandes que las curvas elípticas. Una firma ML-DSA-65 ocupa 3309 bytes donde Ed25519 necesita 64.

### ¿Por qué firmar con Ed25519 y ML-DSA a la vez?

Ed25519 lleva muchos años estudiado, pero una computadora cuántica lo rompe. ML-DSA no tiene ningún ataque cuántico conocido, pero es un estándar joven. Con los dos, una falsificación exige romper ambos.

### ¿verify lanza una excepción cuando la firma es incorrecta?

No. `PqcVault.verify` devuelve `false`. Solo lanza una excepción cuando un argumento no es utilizable, por ejemplo una clave pública que no es una clave válida.

## Fuentes {#sources}

- NIST, [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- OpenJDK, [JEP 497: Quantum-Resistant Module-Lattice-Based Digital Signature Algorithm](https://openjdk.org/jeps/497)
- IETF, [RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)](https://www.rfc-editor.org/rfc/rfc8032)
- [Firmas digitales postcuánticas: ML-DSA explicado]({{page:ml-dsa}})
- [pqc-vault en Maven Central](https://central.sonatype.com/artifact/io.github.cjmont/pqc-vault)
